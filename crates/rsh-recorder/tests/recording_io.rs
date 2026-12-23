//! `RecordingIo` transparency, failure policy, budgets and cancellation.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{BoxFuture, ConnInfo, Env, TestEnv};
use rsh_recorder::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// Each read returns at most `r` bytes, each write accepts at most `w`, and every other poll
/// returns `Pending` (after waking the task).
struct Choppy<S> {
    inner: S,
    r: usize,
    w: usize,
    flip: bool,
}

impl<S> Choppy<S> {
    fn new(inner: S, r: usize, w: usize) -> Self {
        Self {
            inner,
            r: r.max(1),
            w: w.max(1),
            flip: false,
        }
    }
    fn stall(&mut self, cx: &mut Context<'_>) -> bool {
        self.flip = !self.flip;
        if self.flip {
            cx.waker().wake_by_ref();
        }
        self.flip
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Choppy<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.stall(cx) {
            return Poll::Pending;
        }
        let n = self.r.min(buf.remaining());
        let mut tmp = vec![0u8; n];
        let mut rb = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(rb.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Choppy<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.stall(cx) {
            return Poll::Pending;
        }
        let n = self.w.min(buf.len());
        Pin::new(&mut self.inner).poll_write(cx, &buf[..n])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.stall(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Observed {
    server_reads: Vec<Vec<u8>>,
    write_results: Vec<usize>,
    client_received: Vec<u8>,
}

/// Deterministic exchange: the client sends everything and half-closes; the server reads to
/// end-of-stream in `read_buf`-sized calls, answers with `outbound`, shuts down.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut server: S,
    mut client: DuplexStream,
    inbound: &[Vec<u8>],
    outbound: &[Vec<u8>],
    read_buf: usize,
) -> Observed {
    for c in inbound {
        client.write_all(c).await.unwrap();
    }
    client.shutdown().await.unwrap();
    let mut obs = Observed {
        server_reads: Vec::new(),
        write_results: Vec::new(),
        client_received: Vec::new(),
    };
    let mut buf = vec![0u8; read_buf.max(1)];
    loop {
        let n = server.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        obs.server_reads.push(buf[..n].to_vec());
    }
    for c in outbound {
        let mut off = 0;
        while off < c.len() {
            let n = server.write(&c[off..]).await.unwrap();
            obs.write_results.push(n);
            off += n;
        }
    }
    server.shutdown().await.unwrap();
    client.read_to_end(&mut obs.client_received).await.unwrap();
    obs
}

async fn check_transparency(
    inbound: Vec<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    r: usize,
    w: usize,
    read_buf: usize,
) {
    let total: usize = inbound.iter().map(Vec::len).sum::<usize>() + 16;
    let (c1, s1) = tokio::io::duplex(total.max(64) + outbound.iter().map(Vec::len).sum::<usize>());
    let plain = exchange(Choppy::new(s1, r, w), c1, &inbound, &outbound, read_buf).await;

    let (rec, _sink, _obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (c2, s2) = tokio::io::duplex(total.max(64) + outbound.iter().map(Vec::len).sum::<usize>());
    let wrapped = session.wrap_connection(Choppy::new(s2, r, w));
    let handle = wrapped.handle().unwrap();
    let recorded = exchange(wrapped, c2, &inbound, &outbound, read_buf).await;
    assert_eq!(plain, recorded, "wrapper changed what either side observed");

    // The transcript holds exactly the chunks as read and written.
    let t = handle.snapshot();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for item in &t.items {
        if let TranscriptItem::Data { dir, data, .. } = item {
            match dir {
                Direction::Inbound => reads.push(data.to_vec()),
                Direction::Outbound => writes.push(data.len()),
            }
        }
    }
    assert_eq!(reads, recorded.server_reads);
    assert_eq!(writes, recorded.write_results);
    assert!(t.fin(Direction::Inbound).is_some());
    assert!(t.fin(Direction::Outbound).is_some());
    assert_eq!(t.end(), StreamEnd::Clean);
}

#[tokio::test]
async fn transparent_under_partial_reads_and_writes() {
    let inbound = vec![b"hello ".to_vec(), vec![1u8; 300], b"world".to_vec()];
    let outbound = vec![vec![2u8; 257], b"bye".to_vec()];
    for (r, w, rb) in [(1, 1, 1), (3, 7, 5), (64, 2, 100), (1000, 1000, 13)] {
        check_transparency(inbound.clone(), outbound.clone(), r, w, rb).await;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn transparent_for_arbitrary_chunks(
        inbound in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..200), 0..8),
        outbound in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..200), 0..8),
        r in 1usize..80, w in 1usize..80, rb in 1usize..120,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(check_transparency(inbound, outbound, r, w, rb));
    }
}

#[tokio::test]
async fn errors_pass_through_unchanged() {
    let (rec, _s, _o, _e) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    for kind in [
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::TimedOut,
        std::io::ErrorKind::InvalidData,
    ] {
        let mut io = session.wrap_connection(Fails(kind));
        let mut b = [0u8; 1];
        assert_eq!(io.read(&mut b).await.unwrap_err().kind(), kind);
        assert_eq!(io.write(b"x").await.unwrap_err().kind(), kind);
        let end = io.handle().unwrap().snapshot().end();
        let want = match kind {
            std::io::ErrorKind::ConnectionReset => StreamEnd::PeerReset,
            std::io::ErrorKind::TimedOut => StreamEnd::Timeout,
            _ => StreamEnd::Error,
        };
        assert_eq!(end, want);
    }
}

struct Fails(std::io::ErrorKind);

impl AsyncRead for Fails {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::new(self.0, "boom")))
    }
}

impl AsyncWrite for Fails {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::Error::new(self.0, "boom")))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn vectored_writes_record_exactly_what_was_accepted() {
    let (rec, _s, _o, _e) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (mut a, b) = tokio::io::duplex(1024);
    let mut io = session.wrap_connection(Choppy::new(b, 100, 5));
    let bufs = [
        std::io::IoSlice::new(b"ab"),
        std::io::IoSlice::new(b"cdef"),
        std::io::IoSlice::new(b"gh"),
    ];
    let n = io.write_vectored(&bufs).await.unwrap();
    assert!(n > 0);
    let t = io.handle().unwrap().snapshot();
    assert_eq!(t.recorded_bytes(Direction::Outbound), &b"abcdefgh"[..n]);
    let mut got = vec![0u8; n];
    a.read_exact(&mut got).await.unwrap();
    assert_eq!(got, &b"abcdefgh"[..n]);
}

/// Delegates to a memory sink, but refuses objects of one media type.
#[derive(Clone)]
struct PickySink {
    inner: MemorySink,
    refuse: &'static str,
}

impl ObjectSink for PickySink {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        if media_type == self.refuse {
            return Box::pin(async { Err(StorageError::Backend("disk full".into())) });
        }
        self.inner.begin(media_type)
    }
}

fn picky_recorder(policy: FailurePolicy) -> (Recorder, MemorySink, MemoryObserver) {
    let inner = MemorySink::new();
    let obs = MemoryObserver::new(1000);
    let cfg = RecorderConfig {
        failure_policy: policy,
        ..RecorderConfig::default()
    };
    let rec = Recorder::new(
        cfg,
        Arc::new(PickySink {
            inner: inner.clone(),
            refuse: "application/octet-stream",
        }),
        Arc::new(obs.clone()),
        Arc::new(TestEnv::default()),
        ManifestSigner::from_seed([1u8; 32], "k"),
    );
    (rec, inner, obs)
}

#[tokio::test]
async fn fail_closed_stops_the_session() {
    let (rec, _sink, obs) = picky_recorder(FailurePolicy::FailClosed);
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1024);
    let mut io = session.wrap_connection(server);
    let mut stop = session.stop_signal();
    assert!(!stop.is_set());
    client.write_all(b"before").await.unwrap();
    let mut b = [0u8; 6];
    io.read_exact(&mut b).await.unwrap();

    let err = session
        .store_body(BodyMeta::new(BodyRole::Upload), b"payload")
        .await
        .unwrap_err();
    assert!(matches!(err, RecorderError::Storage(_)));
    assert!(session.must_stop());
    tokio::time::timeout(Duration::from_secs(2), stop.wait())
        .await
        .unwrap();
    // The stream now fails, and the transcript says why.
    let e = io.read(&mut b).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::Other);
    assert!(io.write(b"x").await.is_err());
    let t = io.handle().unwrap().snapshot();
    assert_eq!(t.end(), StreamEnd::LocalAbort);
    drop(io);
    assert!(obs.events().iter().any(|e| matches!(
        e,
        RecorderEvent::StorageFailure {
            action: FailureAction::FailedClosed,
            ..
        }
    )));
    let done = session.finish().await.unwrap();
    assert_eq!(done.manifest.storage_failures.len(), 1);
    assert_eq!(
        done.manifest.storage_failures[0].error,
        "storage backend error: disk full"
    );
    assert_eq!(done.manifest.streams[0].end, StreamEnd::LocalAbort);
}

/// A sink that budgets what clients send: it declines a body at its start when the client is
/// `refused`, and at its commit otherwise. Everything else goes to memory.
#[derive(Clone)]
struct BudgetSink {
    inner: MemorySink,
    at_start: bool,
    from: Arc<std::sync::Mutex<Vec<std::net::IpAddr>>>,
}

struct DeclinedAtCommit(Box<dyn ObjectUpload>);

impl ObjectUpload for DeclinedAtCommit {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        self.0.write(chunk)
    }

    fn commit(
        self: Box<Self>,
        _digest: Sha256Digest,
        _size: u64,
    ) -> BoxFuture<'static, Result<rsh_recorder::sink::CommitOutcome, StorageError>> {
        let inner = self.0;
        Box::pin(async move {
            inner.abort().await;
            Err(StorageError::Refused("over budget".into()))
        })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, ()> {
        self.0.abort()
    }
}

impl ObjectSink for BudgetSink {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        self.inner.begin(media_type)
    }

    fn begin_body<'a>(
        &'a self,
        media_type: &'a str,
        from: std::net::IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        self.from.lock().unwrap().push(from);
        Box::pin(async move {
            if self.at_start {
                return Err(StorageError::Refused("over budget".into()));
            }
            let upload = self.inner.begin(media_type).await?;
            Ok(Box::new(DeclinedAtCommit(upload)) as Box<dyn ObjectUpload>)
        })
    }
}

#[tokio::test]
async fn a_body_the_sink_declines_is_a_limit_not_a_failure() {
    for at_start in [true, false] {
        let obs = MemoryObserver::new(1000);
        let sink = BudgetSink {
            inner: MemorySink::new(),
            at_start,
            from: Arc::default(),
        };
        let rec = Recorder::new(
            RecorderConfig {
                failure_policy: FailurePolicy::FailClosed,
                ..RecorderConfig::default()
            },
            Arc::new(sink.clone()),
            Arc::new(obs.clone()),
            Arc::new(TestEnv::default()),
            ManifestSigner::from_seed([1u8; 32], "k"),
        );
        let conn = ConnInfo::for_test();
        let session = rec.start_session(conn.clone());
        let err = session
            .store_body(BodyMeta::new(BodyRole::Upload), b"payload")
            .await
            .unwrap_err();
        assert!(
            matches!(err, RecorderError::Storage(StorageError::Refused(_))),
            "{err:?}"
        );
        assert!(!session.must_stop(), "a declined body stops nothing");
        // Only the body was budgeted, under the client's address.
        assert_eq!(*sink.from.lock().unwrap(), [conn.peer.ip()]);
        let done = session.finish().await.unwrap();
        assert!(done.manifest.storage_failures.is_empty());
        assert_eq!(done.manifest.limits.hit.len(), 1);
        assert_eq!(done.manifest.limits.hit[0].limit, LimitKind::Bodies);
        assert!(done.manifest.limits.hit[0].detail.contains("declined"));
        assert!(done.manifest.bodies_in_progress.is_empty());
        assert!(
            !obs.events()
                .iter()
                .any(|e| matches!(e, RecorderEvent::StorageFailure { .. }))
        );
    }
}

#[tokio::test]
async fn continue_policy_keeps_serving() {
    let (rec, _sink, obs) = picky_recorder(FailurePolicy::ContinueUnrecorded);
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1024);
    let mut io = session.wrap_connection(server);
    assert!(
        session
            .store_body(BodyMeta::new(BodyRole::Upload), b"p")
            .await
            .is_err()
    );
    assert!(!session.must_stop());
    assert!(!session.stop_signal().is_set());
    client.write_all(b"still").await.unwrap();
    let mut b = [0u8; 5];
    io.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"still");
    assert!(obs.events().iter().any(|e| matches!(
        e,
        RecorderEvent::StorageFailure {
            action: FailureAction::Continued,
            ..
        }
    )));
}

async fn wait_finished(obs: &MemoryObserver) -> RecorderEvent {
    for _ in 0..400 {
        if let Some(e) = obs
            .events()
            .into_iter()
            .find(|e| matches!(e, RecorderEvent::CaptureFinished { .. }))
        {
            return e;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("session never finished");
}

#[tokio::test]
async fn dropped_session_is_finished_in_the_background() {
    let (rec, sink, obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1024);
    let mut io = session.wrap_connection(server);
    client.write_all(b"abc").await.unwrap();
    let mut b = [0u8; 3];
    io.read_exact(&mut b).await.unwrap();
    // The task serving the connection is cancelled: everything is dropped.
    drop(io);
    drop(session);
    let e = wait_finished(&obs).await;
    let RecorderEvent::CaptureFinished {
        manifest_sha256,
        end_reason,
        ..
    } = e
    else {
        unreachable!()
    };
    assert_eq!(end_reason, SessionEndReason::Cancelled);
    let m =
        verify_manifest_json(&sink.get(&manifest_sha256).unwrap(), &[rec.trusted_key()]).unwrap();
    assert_eq!(m.end_reason, SessionEndReason::Cancelled);
    assert_eq!(m.streams[0].end, StreamEnd::Dropped);
    let checks = verify_artifacts(&m, &sink).await.unwrap();
    assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
    assert_eq!(rec.bytes_in_use(), 0);
}

#[tokio::test]
async fn cancelling_finish_does_not_interrupt_it() {
    let (rec, sink, obs, _env) = recorder();
    let session = rec.start_session(ConnInfo::for_test());
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let mut io = session.wrap_connection(server);
    let big = vec![9u8; 200_000];
    client.write_all(&big).await.unwrap();
    let mut got = vec![0u8; big.len()];
    io.read_exact(&mut got).await.unwrap();
    // Poll `finish` exactly once, then drop it (the caller's task is cancelled mid-finish).
    let mut fut = Box::pin(session.finish());
    let first = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
    assert!(first, "finish should not complete in one poll");
    drop(fut);
    let RecorderEvent::CaptureFinished {
        manifest_sha256,
        end_reason,
        ..
    } = wait_finished(&obs).await
    else {
        unreachable!()
    };
    assert_eq!(end_reason, SessionEndReason::Finished);
    let m =
        verify_manifest_json(&sink.get(&manifest_sha256).unwrap(), &[rec.trusted_key()]).unwrap();
    // The stream was still open: recorded as such, nothing half-written.
    assert_eq!(m.streams[0].end, StreamEnd::OpenAtFinish);
    assert_eq!(m.streams[0].bytes_recorded.inbound, 200_000);
    let checks = verify_artifacts(&m, &sink).await.unwrap();
    assert!(checks.iter().all(|c| c.status == ArtifactStatus::Intact));
    // Data after the finish is passed through, not recorded.
    client.write_all(b"late").await.unwrap();
    let mut late = [0u8; 4];
    io.read_exact(&mut late).await.unwrap();
    assert_eq!(&late, b"late");
}

#[tokio::test]
async fn recorder_wide_budget_is_shared_and_released() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_total_bytes = 1000;
    cfg.limits.chunk_overhead_bytes = 0;
    let (rec, _sink, obs, _env) = recorder_with(cfg);
    let s1 = rec.start_session(ConnInfo::for_test());
    let mut c2 = ConnInfo::for_test();
    c2.session_id = "ses_two".into();
    let s2 = rec.start_session(c2);
    let (mut a1, b1) = tokio::io::duplex(4096);
    let (mut a2, b2) = tokio::io::duplex(4096);
    let mut io1 = s1.wrap_connection(b1);
    let mut io2 = s2.wrap_connection(b2);
    a1.write_all(&[1u8; 800]).await.unwrap();
    let mut buf = vec![0u8; 800];
    io1.read_exact(&mut buf).await.unwrap();
    assert_eq!(rec.bytes_in_use(), 800);
    a2.write_all(&[2u8; 400]).await.unwrap();
    let mut buf2 = vec![0u8; 400];
    io2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(rec.bytes_in_use(), 800);
    assert!(io2.handle().unwrap().snapshot().truncated());
    assert!(obs.events().iter().any(|e| matches!(
        e,
        RecorderEvent::LimitHit {
            limit: LimitKind::TotalBytes,
            ..
        }
    )));
    drop((io1, io2));
    let _ = s1.finish().await.unwrap();
    assert_eq!(rec.bytes_in_use(), 0);
    let d2 = s2.finish().await.unwrap();
    assert_eq!(d2.manifest.limits.hit[0].limit, LimitKind::TotalBytes);
}

#[tokio::test]
async fn stream_limit_passes_extra_streams_through() {
    let mut cfg = RecorderConfig::default();
    cfg.limits.max_streams_per_session = 1;
    let (rec, _sink, _obs, _env) = recorder_with(cfg);
    let session = rec.start_session(ConnInfo::for_test());
    let (_a, b) = tokio::io::duplex(64);
    let (mut c, d) = tokio::io::duplex(64);
    let first = session.wrap_connection(b);
    let mut second = session.wrap_connection(d);
    assert!(first.stream_id().is_some());
    assert!(second.stream_id().is_none());
    c.write_all(b"ok").await.unwrap();
    let mut buf = [0u8; 2];
    second.read_exact(&mut buf).await.unwrap();
    drop((first, second));
    let done = session.finish().await.unwrap();
    assert_eq!(done.manifest.streams.len(), 1);
    assert_eq!(done.manifest.limits.hit[0].limit, LimitKind::Streams);
}

#[test]
fn test_env_is_the_only_clock() {
    // Sanity: the recorder takes time from Env (TestEnv does not move by itself).
    let env = TestEnv::default();
    let a = env.monotonic();
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(env.monotonic(), a);
}
