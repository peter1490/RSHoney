//! The raw requests a decoy received are kept as objects of their own, byte for byte, named
//! in their events, and marked in the manifest when they hold a credential.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_recorder::sink::CommitOutcome;
use rsh_recorder::{MemorySink, ObjectSink, ObjectUpload, Sha256Digest, StorageError};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::common;

use common::*;

fn str_at<'a>(e: &'a Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(Value::as_str)
}

fn capture<'a>(e: &'a Value, key: &str) -> Option<&'a Value> {
    e.pointer(&format!("/rshoney/capture/{key}"))
}

/// The labels of the body artifacts whose digest is `sha`.
fn labels(artifacts: &[(String, String)], sha: &str) -> Vec<String> {
    artifacts
        .iter()
        .filter(|(d, _)| d == sha)
        .map(|(_, l)| l.clone())
        .collect()
}

/// Sends `bytes`, closes the writing side and reads whatever is answered.
async fn send_all(farm: &Farm, bytes: &[u8]) {
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = s.write_all(bytes).await;
    let _ = s.shutdown().await;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut answer)).await;
}

fn stored(farm: &Farm, event: &Value) -> Vec<u8> {
    let sha = capture(event, "request_sha256")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no raw request in {event}"));
    farm.object(sha)
        .unwrap_or_else(|| panic!("raw request not stored: {event}"))
        .to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_are_kept_byte_for_byte_and_marked_when_they_hold_a_credential() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let plain = get_request("/favicon.ico");
    let login = post_form("/api/login", "username=admin&password=correct-horse");
    let cookie = format!("GET /x HTTP/1.1\r\nHost: {HOST}\r\ncookie: sid=abc\r\n\r\n").into_bytes();
    let mut all = plain.clone();
    all.extend_from_slice(&login);
    all.extend_from_slice(&cookie);
    send_all(&farm, &all).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 3, "{http:?}");
    let manifest = artifact_labels(&farm, &events);
    for (event, sent, marked) in [
        (http[0], &plain, false),
        (http[1], &login, true),
        (http[2], &cookie, true),
    ] {
        assert_eq!(&stored(&farm, event), sent);
        assert_eq!(
            capture(event, "request_bytes").and_then(Value::as_u64),
            Some(sent.len() as u64)
        );
        assert_eq!(
            capture(event, "request_truncated").and_then(Value::as_bool),
            Some(false),
            "{event}"
        );
        assert_eq!(
            capture(event, "request_form").and_then(Value::as_str),
            Some("exact")
        );
        assert_eq!(
            capture(event, "request_access").and_then(Value::as_str),
            marked.then_some("credential"),
            "{event}"
        );
        let sha = capture(event, "request_sha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let named = labels(&manifest, sha);
        assert_eq!(named.len(), 1, "{named:?}");
        assert_eq!(named[0].ends_with(CREDENTIAL_MARK), marked, "{named:?}");
    }
    // The login's body object holds the password too: it is marked like the request.
    let body = str_at(http[1], "/rshoney/capture/request_body_sha256").unwrap_or_default();
    assert!(
        labels(&manifest, body)
            .iter()
            .all(|l| l.ends_with(CREDENTIAL_MARK))
    );
    // The stored objects are not events: no other event than the credential's has the
    // password.
    for e in &events {
        if dataset(e) != "rshoney.credential" {
            assert!(!e.to_string().contains("correct-horse"), "{e}");
        }
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_and_oversized_requests_are_kept_too() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let garbage = b"\x01\x02\x00not a request\r\nAuthorization: Basic eDp5\r\n\r\n".to_vec();
    send_all(&farm, &garbage).await;
    let body = "a".repeat(100_000);
    let long = post_form("/api/nope", &body);
    send_all(&farm, &long).await;

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2, "{http:?}");
    let of = |bytes: usize| {
        *http
            .iter()
            .find(|e| capture(e, "request_bytes").and_then(Value::as_u64) == Some(bytes as u64))
            .unwrap_or_else(|| panic!("no request of {bytes} bytes: {http:?}"))
    };
    let bad = of(garbage.len());
    assert_eq!(stored(&farm, bad), garbage);
    assert_eq!(
        capture(bad, "request_access").and_then(Value::as_str),
        Some("credential")
    );
    // Cut at the policy's limit (64 KiB by default), and said so.
    let cut = of(long.len());
    assert_eq!(stored(&farm, cut), long[..64 * 1024]);
    assert_eq!(
        capture(cut, "request_truncated").and_then(Value::as_bool),
        Some(true)
    );
    // The body object still holds the whole body.
    let sha = str_at(cut, "/rshoney/capture/request_body_sha256").unwrap_or_default();
    assert_eq!(farm.object(sha).as_deref(), Some(body.as_bytes()));
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_request_is_kept_in_its_http1_form_and_says_so() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, conn) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(conn);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    let password = "username=admin&password=correct-horse";
    for (method, path, body) in [
        ("GET", "/favicon.ico", None),
        ("POST", "/api/login", Some(password)),
    ] {
        let mut req = http::Request::builder()
            .method(method)
            .uri(format!("https://{HOST}{path}"));
        if let Some(b) = body {
            req = req
                .header("content-type", "application/x-www-form-urlencoded")
                .header("content-length", b.len().to_string());
        }
        let req = req.body(()).unwrap_or_else(|e| panic!("{e}"));
        let (resp, mut stream) = client
            .send_request(req, body.is_none())
            .unwrap_or_else(|e| panic!("{e}"));
        if let Some(b) = body {
            stream
                .send_data(b.as_bytes().to_vec().into(), true)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let resp = resp.await.unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut got = resp.into_body();
        while let Some(chunk) = got.data().await {
            let chunk = chunk.unwrap_or_else(|e| panic!("{e}"));
            let _ = got.flow_control().release_capacity(chunk.len());
        }
    }
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2, "{http:?}");
    let manifest = artifact_labels(&farm, &events);
    for (event, line, marked) in [
        (http[0], "GET /favicon.ico HTTP/1.1\r\n", false),
        (http[1], "POST /api/login HTTP/1.1\r\n", true),
    ] {
        let bytes = stored(&farm, event);
        assert!(bytes.starts_with(line.as_bytes()), "{bytes:?}");
        assert_eq!(
            capture(event, "request_form").and_then(Value::as_str),
            Some("rebuilt"),
            "{event}"
        );
        assert_eq!(
            capture(event, "request_truncated").and_then(Value::as_bool),
            Some(false),
            "{event}"
        );
        assert_eq!(
            capture(event, "request_access").and_then(Value::as_str),
            marked.then_some("credential"),
            "{event}"
        );
        if marked {
            assert!(bytes.ends_with(password.as_bytes()), "{bytes:?}");
            let body = str_at(event, "/rshoney/capture/request_body_sha256").unwrap_or_default();
            assert_eq!(farm.object(body).as_deref(), Some(password.as_bytes()));
            assert!(
                labels(&manifest, body)
                    .iter()
                    .all(|l| l.ends_with(CREDENTIAL_MARK))
            );
        }
    }
    farm.stop().await;
}

/// A recording sink that declines everything a client sends, as a spool whose room for it is
/// used up does, and takes captures and manifests.
struct NoRoomForClients(Arc<MemorySink>);

impl ObjectSink for NoRoomForClients {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        self.0.begin(media_type)
    }

    fn begin_body<'a>(
        &'a self,
        _media_type: &'a str,
        _from: IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(async { Err(StorageError::Refused("no room".into())) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_the_spool_has_no_room_for_says_what_is_missing() {
    let objects = Arc::new(MemorySink::new());
    let mut farm = Farm::start(FarmOpts {
        object_sink: Some(Arc::new(NoRoomForClients(objects.clone()))),
        ..FarmOpts::default()
    })
    .await;
    farm.sink = objects;
    send_all(
        &farm,
        &post_form("/api/login", "username=a&password=correct-horse"),
    )
    .await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 1, "{http:?}");
    for key in ["request_not_kept", "request_body_not_kept"] {
        assert_eq!(
            capture(http[0], key).and_then(Value::as_str),
            Some("budget"),
            "{}",
            http[0]
        );
    }
    for key in ["request_sha256", "request_body_sha256", "request_access"] {
        assert!(capture(http[0], key).is_none(), "{}", http[0]);
    }
    assert_eq!(of_dataset(&events, "rshoney.credential").len(), 1);
    // The session's own recording is there, and nothing failed: the twin gate stays open.
    assert!(artifact_labels(&farm, &events).is_empty());
    let metrics = farm.node().metrics();
    assert_eq!(metrics.recorder_failures.load(Ordering::SeqCst), 0);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_request_again_is_one_object() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    send_all(&farm, &get_request("/favicon.ico").repeat(3)).await;

    let events = farm.wait_summaries(1).await;
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 3, "{http:?}");
    let shas: Vec<_> = http
        .iter()
        .map(|e| capture(e, "request_sha256").and_then(Value::as_str))
        .collect();
    assert!(
        shas.iter().all(|s| *s == shas[0] && s.is_some()),
        "{shas:?}"
    );
    let manifest = artifact_labels(&farm, &events);
    assert_eq!(manifest.len(), 1, "{manifest:?}");
    farm.stop().await;
}

/// A recording sink whose store is slow: what a client sent is committed only once `open`
/// says so.
struct HeldStore {
    inner: Arc<MemorySink>,
    open: watch::Receiver<bool>,
}

struct HeldUpload(Box<dyn ObjectUpload>, watch::Receiver<bool>);

impl ObjectUpload for HeldUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        self.0.write(chunk)
    }

    fn commit(
        self: Box<Self>,
        digest: Sha256Digest,
        size: u64,
    ) -> BoxFuture<'static, Result<CommitOutcome, StorageError>> {
        let HeldUpload(inner, mut open) = *self;
        Box::pin(async move {
            let _ = open.wait_for(|o| *o).await;
            inner.commit(digest, size).await
        })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, ()> {
        self.0.abort()
    }
}

impl ObjectSink for HeldStore {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        self.inner.begin(media_type)
    }

    fn begin_body<'a>(
        &'a self,
        media_type: &'a str,
        _from: IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(async move {
            let upload = self.inner.begin(media_type).await?;
            Ok(Box::new(HeldUpload(upload, self.open.clone())) as Box<dyn ObjectUpload>)
        })
    }
}

/// A farm whose store holds what clients send until the sender says `true`.
async fn farm_with_a_held_store() -> (Farm, watch::Sender<bool>) {
    let objects = Arc::new(MemorySink::new());
    let (open, held) = watch::channel(false);
    let mut farm = Farm::start(FarmOpts {
        object_sink: Some(Arc::new(HeldStore {
            inner: objects.clone(),
            open: held,
        })),
        ..FarmOpts::default()
    })
    .await;
    farm.sink = objects;
    (farm, open)
}

/// Reads until `count` answers have arrived, or for ten seconds.
async fn read_answers(s: &mut (impl AsyncReadExt + Unpin), count: usize, within: u64) -> usize {
    let mut got = Vec::new();
    let answers = |got: &[u8]| got.windows(9).filter(|w| w == b"HTTP/1.1 ").count();
    let mut buf = [0u8; 4096];
    let until = tokio::time::Instant::now() + Duration::from_secs(within);
    while answers(&got) < count {
        match tokio::time::timeout_at(until, s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    answers(&got)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_waits_for_the_object_store() {
    let (mut farm, open) = farm_with_a_held_store().await;
    let login = post_form("/api/login", "username=admin&password=correct-horse");
    let plain = get_request("/favicon.ico");
    // Over TLS too: the client hello is one more object.
    let mut tls = tls_connect(farm.https_addr(), &[b"http/1.1"]).await;
    let mut clear = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    for request in [&login, &plain] {
        clear
            .write_all(request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_answers(&mut clear, 1, 10).await, 1);
        tls.write_all(request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_answers(&mut tls, 1, 10).await, 1);
    }
    // Not one event of a request has left: each names what is stored.
    assert!(of_dataset(&farm.event_values(), "rshoney.http").is_empty());
    drop(clear);
    drop(tls);
    let _ = open.send(true);

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 4, "{http:?}");
    for e in &http {
        assert!(!stored(&farm, e).is_empty());
    }
    let hello = of_dataset(&events, "rshoney.tls");
    let sha = str_at(hello[0], "/rshoney/tls/client_hello/sha256").unwrap_or_default();
    assert!(farm.object(sha).is_some(), "{}", hello[0]);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_queue_holds_the_next_request_and_drops_nothing() {
    let (mut farm, open) = farm_with_a_held_store().await;
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let requests: Vec<u8> = (0..40)
        .flat_map(|i| get_request(&format!("/n/{i}")))
        .collect();
    s.write_all(&requests)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // Sixteen wait to be published: that is the bound, and the client sees a busy server.
    let early = read_answers(&mut s, 40, 2).await;
    assert!((16..=17).contains(&early), "{early}");
    let _ = open.send(true);
    assert_eq!(early + read_answers(&mut s, 40 - early, 10).await, 40);
    drop(s);

    let events = farm.wait_summaries(1).await;
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 40);
    for (i, e) in http.iter().enumerate() {
        assert_eq!(
            str_at(e, "/url/path"),
            Some(format!("/n/{i}").as_str()),
            "{e}"
        );
        assert!(capture(e, "request_sha256").is_some(), "{e}");
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_stopped_while_the_store_is_slow_still_publishes_its_requests() {
    let (mut farm, _open) = farm_with_a_held_store().await;
    let mut s = TcpStream::connect(farm.http_addr())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut requests = post_form("/api/login", "username=admin&password=correct-horse");
    requests.extend((1..20).flat_map(|i| get_request(&format!("/n/{i}"))));
    s.write_all(&requests)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let answered = read_answers(&mut s, 20, 2).await;
    assert!((16..=17).contains(&answered), "{answered}");
    // The store never answers, and the node stops with the connection open and a request
    // waiting for room.
    farm.stop().await;

    let events = farm.event_values();
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), answered + 1, "{events:?}");
    let login = http[0];
    for key in ["request_not_kept", "request_body_not_kept"] {
        assert_eq!(
            capture(login, key).and_then(Value::as_str),
            Some("stopped"),
            "{login}"
        );
    }
    // The one that was waiting was not answered, and says so.
    let last = http[answered];
    assert_eq!(
        str_at(last, "/rshoney/response/cause"),
        Some("cancelled"),
        "{last}"
    );
    assert_eq!(
        last.pointer("/rshoney/response/answered"),
        Some(&Value::Bool(false)),
        "{last}"
    );
    assert_eq!(of_dataset(&events, "rshoney.credential").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_never_became_whole_is_recorded_with_its_password() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    // Part of the body, then FIN.
    let body_cut = format!(
        "POST /api/login HTTP/1.1\r\nHost: {HOST}\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: 100\r\n\r\n\
         username=admin&password=correct-horse"
    )
    .into_bytes();
    send_all(&farm, &body_cut).await;
    // A head cut by FIN.
    let head_cut = format!("GET /admin HTTP/1.1\r\nHost: {HOST}\r\nx-a: 1").into_bytes();
    send_all(&farm, &head_cut).await;

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2, "{http:?}");
    for sent in [&body_cut, &head_cut] {
        let e = http
            .iter()
            .find(|e| {
                capture(e, "request_bytes").and_then(Value::as_u64) == Some(sent.len() as u64)
            })
            .unwrap_or_else(|| panic!("not recorded: {http:?}"));
        assert_eq!(&stored(&farm, e), sent);
        assert_eq!(
            e.pointer("/rshoney/response/answered"),
            Some(&Value::Bool(false)),
            "{e}"
        );
        assert!(str_at(e, "/rshoney/response/cause").is_some(), "{e}");
    }
    let credentials = of_dataset(&events, "rshoney.credential");
    assert_eq!(credentials.len(), 1, "{credentials:?}");
    assert_eq!(str_at(credentials[0], "/user/name"), Some("admin"));
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// HTTP/2: what the engine does not hand over whole, or at all
// ---------------------------------------------------------------------------------------------

/// A TLS connection to the farm's HTTPS decoy speaking HTTP/2 through the `h2` client, and the
/// task that drives it.
async fn h2_client(
    farm: &Farm,
) -> (
    h2::client::SendRequest<bytes::Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, conn) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(conn);
    let client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    (client, driver)
}

fn h2_request(method: &str, path: &str, headers: &[(&str, &str)]) -> http::Request<()> {
    let mut req = http::Request::builder()
        .method(method)
        .uri(format!("https://{HOST}{path}"));
    for (n, v) in headers {
        req = req.header(*n, *v);
    }
    req.body(()).unwrap_or_else(|e| panic!("{e}"))
}

/// Reads an HTTP/2 answer to its end.
async fn drain(resp: http::Response<h2::RecvStream>) -> Vec<u8> {
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            break;
        };
        let _ = body.flow_control().release_capacity(chunk.len());
        got.extend_from_slice(&chunk);
    }
    got
}

fn request_events(events: &[Value]) -> Vec<&Value> {
    of_dataset(events, "rshoney.http")
}

fn flag(e: &Value, pointer: &str) -> Option<bool> {
    e.pointer(pointer).and_then(Value::as_bool)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_request_with_trailers_says_what_was_dropped() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let (mut client, driver) = h2_client(&farm).await;
    let req = h2_request("POST", "/api/upload", &[("content-type", "text/plain")]);
    let (resp, mut stream) = client
        .send_request(req, false)
        .unwrap_or_else(|e| panic!("{e}"));
    stream
        .send_data(bytes::Bytes::from_static(b"hello upload"), false)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", http::HeaderValue::from_static("9f9f9f"));
    trailers.insert(
        "authorization",
        http::HeaderValue::from_static("Basic dHI6QXRrLVRyYWlsZXI="),
    );
    stream
        .send_trailers(trailers)
        .unwrap_or_else(|e| panic!("{e}"));
    let resp = resp.await.unwrap_or_else(|e| panic!("{e}"));
    let _ = drain(resp).await;
    drop(stream);
    // A request without trailers on the same connection is still the whole of it.
    let req = h2_request("POST", "/api/upload", &[("content-type", "text/plain")]);
    let (resp, mut stream) = client
        .send_request(req, false)
        .unwrap_or_else(|e| panic!("{e}"));
    stream
        .send_data(bytes::Bytes::from_static(b"plain upload"), true)
        .unwrap_or_else(|e| panic!("{e}"));
    let resp = resp.await.unwrap_or_else(|e| panic!("{e}"));
    let _ = drain(resp).await;
    drop(stream);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = request_events(&events);
    assert_eq!(http.len(), 2, "{http:?}");
    let (with, without) = (http[0], http[1]);
    assert_eq!(
        flag(with, "/rshoney/capture/request_truncated"),
        Some(true),
        "{with}"
    );
    assert_eq!(
        flag(with, "/rshoney/capture/request_trailers_dropped"),
        Some(true),
        "{with}"
    );
    let listed = with
        .pointer("/rshoney/http/request_trailers")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no trailers in {with}"));
    let value_of = |name: &str| {
        listed
            .iter()
            .find(|f| str_at(f, "/name") == Some(name))
            .and_then(|f| str_at(f, "/value"))
            .map(str::to_owned)
    };
    assert_eq!(value_of("x-checksum").as_deref(), Some("9f9f9f"), "{with}");
    // A credential in a trailer is cut from the event as one in a header is, and reported.
    assert!(value_of("authorization").is_some(), "{with}");
    for e in &events {
        let text = e.to_string();
        if dataset(e) != "rshoney.credential" {
            assert!(!text.contains("dHI6QXRrLVRyYWlsZXI="), "{e}");
            assert!(!text.contains("Atk-Trailer"), "{e}");
        }
    }
    assert_eq!(
        of_dataset(&events, "rshoney.credential")
            .iter()
            .filter(|c| c.to_string().contains("Atk-Trailer"))
            .count(),
        1,
        "{events:?}"
    );
    // The rebuilt request has no trailers: it ends with the body.
    let bytes = stored(&farm, with);
    assert!(bytes.ends_with(b"hello upload"), "{bytes:?}");
    assert_eq!(
        flag(without, "/rshoney/capture/request_truncated"),
        Some(false),
        "{without}"
    );
    assert!(
        capture(without, "request_trailers_dropped").is_none()
            && without.pointer("/rshoney/http/request_trailers").is_none(),
        "{without}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_upload_reset_midway_is_recorded() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let (mut client, driver) = h2_client(&farm).await;
    let sent = b"username=admin&password=Atk-Reset-Midway&rest=";
    let req = h2_request(
        "POST",
        "/api/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "4096"),
        ],
    );
    let (resp, mut stream) = client
        .send_request(req, false)
        .unwrap_or_else(|e| panic!("{e}"));
    stream
        .send_data(bytes::Bytes::from_static(sent), false)
        .unwrap_or_else(|e| panic!("{e}"));
    // The server reads what was sent before the reset reaches it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    stream.send_reset(h2::Reason::CANCEL);
    assert!(resp.await.is_err(), "a reset stream has no answer");
    // The connection goes on: a second request is answered.
    let (resp, _) = client
        .send_request(h2_request("GET", "/favicon.ico", &[]), true)
        .unwrap_or_else(|e| panic!("{e}"));
    let resp = resp.await.unwrap_or_else(|e| panic!("{e}"));
    let _ = drain(resp).await;
    drop(stream);
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = request_events(&events);
    assert_eq!(http.len(), 2, "{http:?}");
    let cut = http
        .iter()
        .find(|e| str_at(e, "/url/path") == Some("/api/login"))
        .unwrap_or_else(|| panic!("the reset upload is not recorded: {http:?}"));
    assert_eq!(
        flag(cut, "/rshoney/response/answered"),
        Some(false),
        "{cut}"
    );
    assert_eq!(
        str_at(cut, "/rshoney/response/cause"),
        Some("client_reset"),
        "{cut}"
    );
    assert_eq!(
        flag(cut, "/rshoney/capture/request_truncated"),
        Some(true),
        "{cut}"
    );
    let bytes = stored(&farm, cut);
    assert!(
        bytes.starts_with(b"POST /api/login HTTP/1.1\r\n") && bytes.ends_with(sent),
        "{:?}",
        String::from_utf8_lossy(&bytes)
    );
    assert_eq!(
        capture(cut, "request_access").and_then(Value::as_str),
        Some("credential"),
        "{cut}"
    );
    // The password it held is in a credential event, and only there.
    let credentials = of_dataset(&events, "rshoney.credential");
    assert!(
        credentials
            .iter()
            .any(|c| c.to_string().contains("Atk-Reset-Midway")),
        "{events:?}"
    );
    for e in &events {
        if dataset(e) != "rshoney.credential" {
            assert!(!e.to_string().contains("Atk-Reset-Midway"), "{e}");
        }
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_upload_of_a_client_that_leaves_is_recorded() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let (mut client, driver) = h2_client(&farm).await;
    let req = h2_request(
        "POST",
        "/api/upload",
        &[
            ("content-type", "application/octet-stream"),
            ("content-length", "100000"),
        ],
    );
    let (_resp, mut stream) = client
        .send_request(req, false)
        .unwrap_or_else(|e| panic!("{e}"));
    stream
        .send_data(bytes::Bytes::from_static(b"MZ-first-part-of-a-tool"), false)
        .unwrap_or_else(|e| panic!("{e}"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The TCP connection goes away with the stream open: no reset, no GOAWAY.
    driver.abort();
    let _ = driver.await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = request_events(&events);
    assert_eq!(http.len(), 1, "{events:?}");
    let cut = http[0];
    assert_eq!(
        flag(cut, "/rshoney/response/answered"),
        Some(false),
        "{cut}"
    );
    let cause = str_at(cut, "/rshoney/response/cause").unwrap_or_default();
    assert!(
        matches!(cause, "client_closed" | "client_reset"),
        "{cause}: {cut}"
    );
    let bytes = stored(&farm, cut);
    assert!(
        bytes.ends_with(b"MZ-first-part-of-a-tool"),
        "{:?}",
        String::from_utf8_lossy(&bytes)
    );
    drop(stream);
    farm.stop().await;
}

/// An HTTP/2 frame.
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let mut f = vec![len[1], len[2], len[3], kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// A request reset in the packet that carries it is either handled and recorded or counted:
/// never silently gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_request_reset_before_it_is_read_is_accounted_for() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let mut tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    // HPACK: :method GET, :scheme https (indexed), :path and :authority as literals.
    let mut block = vec![0x82, 0x87, 0x04];
    let path = "/rapid-reset-probe";
    block.push(u8::try_from(path.len()).unwrap_or(0));
    block.extend_from_slice(path.as_bytes());
    block.push(0x01);
    block.push(u8::try_from(HOST.len()).unwrap_or(0));
    block.extend_from_slice(HOST.as_bytes());
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, &[]));
    out.extend(frame(1, 0x5, 1, &block));
    out.extend(frame(3, 0, 1, &8u32.to_be_bytes()));
    tls.write_all(&out).await.unwrap_or_else(|e| panic!("{e}"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = tls.shutdown().await;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut answer)).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let recorded = request_events(&events)
        .iter()
        .any(|e| str_at(e, "/url/path") == Some(path));
    let counted = events
        .iter()
        .any(|e| e.to_string().contains("requests_not_handled"));
    assert!(recorded || counted, "{events:?}");
    farm.stop().await;
}

/// The bytes of an HTTP/2 connection that asks for `path` once.
fn h2_get_bytes(path: &str) -> Vec<u8> {
    // HPACK: :method GET, :scheme https (indexed), :path and :authority as literals.
    let mut block = vec![0x82, 0x87, 0x04];
    block.push(u8::try_from(path.len()).unwrap_or(0));
    block.extend_from_slice(path.as_bytes());
    block.push(0x01);
    block.push(u8::try_from(HOST.len()).unwrap_or(0));
    block.extend_from_slice(HOST.as_bytes());
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, &[]));
    out.extend(frame(1, 0x5, 1, &block));
    out
}

/// A client that sends its request and is gone before any answer (one shot of a scanner or
/// an exploit) has it recorded, over HTTP/2 as over HTTP/1.1. The decoy writes first over
/// HTTP/2, finds the connection reset, and has to read what arrived all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_of_a_client_that_leaves_at_once_is_recorded() {
    const CLIENTS: usize = 10;
    for alpn in ["h2", "http/1.1"] {
        let mut farm = Farm::start(FarmOpts::default()).await;
        for i in 0..CLIENTS {
            let path = format!("/left-at-once-{i}");
            let mut tls = tls_connect(farm.https_addr(), &[alpn.as_bytes()]).await;
            let out = if alpn == "h2" {
                h2_get_bytes(&path)
            } else {
                format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n").into_bytes()
            };
            tls.write_all(&out).await.unwrap_or_else(|e| panic!("{e}"));
            tls.flush().await.unwrap_or_else(|e| panic!("{e}"));
            drop(tls);
        }
        let events = farm.wait_summaries(CLIENTS).await;
        assert_events_valid(&events);
        // A connection that broke in its TLS handshake never carried its request here.
        let carried = summaries(&events)
            .iter()
            .filter(|e| str_at(e, "/rshoney/connection/close_reason") != Some("tls_failed"))
            .count();
        assert!(carried > 0, "{alpn}: {events:?}");
        let recorded: std::collections::BTreeSet<&str> = request_events(&events)
            .iter()
            .filter_map(|e| str_at(e, "/url/path"))
            .collect();
        assert_eq!(recorded.len(), carried, "{alpn}: {events:?}");
        farm.stop().await;
    }
}

/// The illustrative bundle with `interim` as its `interim/test.yaml`, in `dir`.
fn bundle_with_interim(dir: &std::path::Path, interim: &str) -> std::path::PathBuf {
    let out = dir.join("interim-bundle");
    let mut todo = vec![(bundle_dir(), out.clone())];
    while let Some((from, to)) = todo.pop() {
        std::fs::create_dir_all(&to).unwrap_or_else(|e| panic!("{e}"));
        for entry in std::fs::read_dir(&from)
            .unwrap_or_else(|e| panic!("{}: {e}", from.display()))
            .flatten()
        {
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                todo.push((entry.path(), target));
            } else {
                std::fs::copy(entry.path(), &target).unwrap_or_else(|e| panic!("{e}"));
            }
        }
    }
    std::fs::create_dir_all(out.join("interim")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(out.join("interim/test.yaml"), interim).unwrap_or_else(|e| panic!("{e}"));
    let manifest = out.join("manifest.yaml");
    let text = std::fs::read_to_string(&manifest).unwrap_or_else(|e| panic!("{e}"));
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(interim.as_bytes()));
    let line = format!(
        "  - {{ path: \"interim/test.yaml\", sha256: {digest}, size: {} }}",
        interim.len()
    );
    // The manifest's entries are sorted by path, and each starts with it.
    let (head, entries) = text
        .split_once("files:\n")
        .unwrap_or_else(|| panic!("{text}"));
    let mut entries: Vec<&str> = entries.lines().chain([line.as_str()]).collect();
    entries.sort_unstable();
    let text = format!("{head}files:\n{}\n", entries.join("\n"));
    std::fs::write(&manifest, text).unwrap_or_else(|e| panic!("{e}"));
    out
}

/// Sends `req` and returns the statuses of the interim answers, then the final one.
async fn statuses(
    client: &mut h2::client::SendRequest<bytes::Bytes>,
    req: http::Request<()>,
    body: Option<&'static [u8]>,
) -> (Vec<u16>, u16) {
    let (mut resp, stream) = client
        .send_request(req, body.is_none())
        .unwrap_or_else(|e| panic!("{e}"));
    let mut stream = stream;
    if let Some(body) = body {
        stream
            .send_data(bytes::Bytes::from_static(body), true)
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let mut interim = Vec::new();
    while let Some(next) = std::future::poll_fn(|cx| resp.poll_informational(cx)).await {
        let next = next.unwrap_or_else(|e| panic!("{e}"));
        interim.push(next.status().as_u16());
    }
    let last = resp.await.unwrap_or_else(|e| panic!("{e}"));
    let status = last.status().as_u16();
    let _ = drain(last).await;
    (interim, status)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_answer_sends_its_interim_responses_where_the_engine_can() {
    const INTERIM: &str = r#"# UNVERIFIED — not captured from a reference system
interim:
  - route: api-upload
    before: body
    status: HTTP/1.1 103 Early Hints
    headers:
      - [Link, "</style.css>; rel=preload"]
  - route: api-upload
    status: HTTP/1.1 102 Processing
  - route: favicon
    status: HTTP/1.1 103 Early Hints
"#;
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut rsh_farm::config::NodeConfig, dir| {
            let bundle = bundle_with_interim(dir, INTERIM);
            c.catalog.bundles.insert(
                PROFILE.into(),
                rsh_farm::config::BundleLocation::Path(bundle),
            );
        })),
        ..FarmOpts::default()
    })
    .await;
    let (mut client, driver) = h2_client(&farm).await;
    let form = &[("content-type", "text/plain"), ("content-length", "5")];
    let upload = h2_request("POST", "/api/upload", form);
    let (interim, status) = statuses(&mut client, upload, Some(b"hello")).await;
    assert_eq!((interim, status), (vec![103, 102], 415));
    // A request without a body has no way to be sent an interim answer.
    let favicon = h2_request("GET", "/favicon.ico", &[]);
    let (interim, status) = statuses(&mut client, favicon, None).await;
    assert_eq!((interim, status), (Vec::new(), 200));
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), driver).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = request_events(&events);
    assert_eq!(http.len(), 2, "{http:?}");
    let not_sent = |path: &str| {
        http.iter()
            .find(|e| str_at(e, "/url/path") == Some(path))
            .and_then(|e| e.pointer("/rshoney/response/interim_not_sent"))
            .and_then(Value::as_u64)
    };
    assert_eq!(not_sent("/api/upload"), None);
    assert_eq!(not_sent("/favicon.ico"), Some(1));
    farm.stop().await;
}

/// A literal header field without indexing, name and value as they are (both short).
fn literal_field(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0);
    for s in [name, value] {
        block.push(u8::try_from(s.len()).unwrap_or(0));
        block.extend_from_slice(s.as_bytes());
    }
}

/// Sends `out` over a new h2 connection, waits, closes and returns the events.
async fn h2_raw(farm: &Farm, out: &[u8]) -> Vec<Value> {
    let mut tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    tls.write_all(out).await.unwrap_or_else(|e| panic!("{e}"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = tls.shutdown().await;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut answer)).await;
    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    events
}

/// A request the engine answers with its persona's own 400 page is an event all the same,
/// with the status sent and what its fields hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_request_the_engine_answers_itself_is_recorded() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut rsh_farm::config::NodeConfig, _| {
            c.catalog.h2_personas.insert(
                "illustrative-alpha".into(),
                crate_dir().join("../../profiles/h2/nginx/1.30.9/persona.yaml"),
            );
        })),
        ..FarmOpts::default()
    })
    .await;
    // :method GET, :scheme https (indexed), :authority and :path as literals.
    let block = |path: Option<&str>, fields: &[(&str, &str)]| {
        let mut b = vec![0x82, 0x87, 0x01];
        b.push(u8::try_from(HOST.len()).unwrap_or(0));
        b.extend_from_slice(HOST.as_bytes());
        if let Some(path) = path {
            b.push(0x04);
            b.push(u8::try_from(path.len()).unwrap_or(0));
            b.extend_from_slice(path.as_bytes());
        }
        for (n, v) in fields {
            literal_field(&mut b, n, v);
        }
        b
    };
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, &[]));
    // admin:hunter2
    let auth = ("authorization", "Basic YWRtaW46aHVudGVyMg==");
    out.extend(frame(
        1,
        0x5,
        1,
        &block(Some("/upper"), &[("X-A", "1"), auth]),
    ));
    out.extend(frame(1, 0x5, 3, &block(None, &[])));
    out.extend(frame(1, 0x5, 5, &block(Some("/plain"), &[])));
    // A name no server reads, with a password all the same: admin:swordfish
    let spaced = ("authorization ", "Basic YWRtaW46c3dvcmRmaXNo");
    out.extend(frame(1, 0x5, 7, &block(Some("/spaced"), &[spaced])));
    let events = h2_raw(&farm, &out).await;
    let http = request_events(&events);
    assert_eq!(http.len(), 4, "{events:?}");
    assert!(
        http.iter()
            .all(|e| !e.to_string().contains("YWRtaW46c3dvcmRmaXNo")),
        "{http:?}"
    );
    let refused: Vec<&&Value> = http
        .iter()
        .filter(|e| str_at(e, "/rshoney/response/cause") == Some("policy"))
        .collect();
    assert_eq!(refused.len(), 3, "{http:?}");
    for e in &refused {
        assert_eq!(flag(e, "/rshoney/response/answered"), Some(true), "{e}");
        let status = e.pointer("/http/response/status_code");
        assert_eq!(status.and_then(Value::as_u64), Some(400), "{e}");
    }
    assert!(
        refused
            .iter()
            .any(|e| str_at(e, "/url/path") == Some("/upper")),
        "{http:?}"
    );
    let credentials = of_dataset(&events, "rshoney.credential");
    assert_eq!(credentials.len(), 2, "{events:?}");
    assert!(
        credentials
            .iter()
            .all(|c| c.to_string().contains("\"admin\"")),
        "{events:?}"
    );
    farm.stop().await;
}

/// Streams over the concurrency limit are reset before the decoy sees them: their number is
/// reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_streams_over_the_limit_are_counted() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend(frame(4, 0, 0, &[]));
    // Eight uploads whose bodies never come; the persona allows four streams at once.
    for i in 0..8u32 {
        let mut block = vec![0x83, 0x87, 0x04, 2, b'/', b'u', 0x01];
        block.push(u8::try_from(HOST.len()).unwrap_or(0));
        block.extend_from_slice(HOST.as_bytes());
        out.extend(frame(1, 0x4, i * 2 + 1, &block));
    }
    let events = h2_raw(&farm, &out).await;
    assert_eq!(request_events(&events).len(), 4, "{events:?}");
    let anomaly = of_dataset(&events, "rshoney.anomaly")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/anomaly/code") == Some("streams_refused"))
        .unwrap_or_else(|| panic!("{events:?}"));
    let detail = str_at(anomaly, "/rshoney/anomaly/detail").unwrap_or_default();
    assert!(detail.starts_with("4 "), "{detail}");
    assert!(
        detail.contains("concurrent-streams-exceeded: 4"),
        "{detail}"
    );
    farm.stop().await;
}
