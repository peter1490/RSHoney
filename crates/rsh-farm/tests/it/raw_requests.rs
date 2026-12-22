//! The raw requests a decoy received are kept as objects of their own, byte for byte, named
//! in their events, and marked in the manifest when they hold a credential.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_recorder::{MemorySink, ObjectSink, ObjectUpload, StorageError};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
            Some("wire")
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
