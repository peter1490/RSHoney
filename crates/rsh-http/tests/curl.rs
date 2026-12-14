//! End to end with `/usr/bin/curl` against the engine on an ephemeral port. Skipped when
//! curl is not installed.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use common::*;
use rsh_http::*;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const CURL: &str = "/usr/bin/curl";

fn curl_available() -> bool {
    if Path::new(CURL).exists() {
        true
    } else {
        eprintln!("skipping: {CURL} not found");
        false
    }
}

/// Accepts `n` connections and serves each with the same handler.
async fn server(handler: Arc<TestHandler>, n: usize) -> (SocketAddr, JoinHandle<Vec<HttpSummary>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..n {
            let (sock, peer) = listener.accept().await.unwrap();
            let mut conn = rsh_base::ConnInfo::for_test();
            conn.peer = peer;
            conn.local = addr;
            let s = serve_connection(
                sock,
                conn,
                Arc::new(ConnPolicy::default()),
                handler.clone(),
                Arc::new(rsh_base::SystemEnv::new()),
            )
            .await
            .unwrap();
            out.push(s);
        }
        out
    });
    (addr, task)
}

async fn curl(args: &[&str]) -> (String, String) {
    let out = tokio::process::Command::new(CURL)
        .arg("-q")
        .args(["-sS", "--http1.1", "--noproxy", "*", "--max-time", "20"])
        .args(args)
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn curl_keep_alive_reuses_one_connection() {
    if !curl_available() {
        return;
    }
    let h = TestHandler::new(|i| {
        let r = i.request().unwrap();
        let body = format!("path={}", String::from_utf8_lossy(&r.head.target));
        ResponsePlan::message(
            Message::new("HTTP/1.1 200 OK")
                .header("Server", "test")
                .header("Content-Length", body.len().to_string())
                .body(body),
        )
    });
    let (addr, task) = server(h.clone(), 1).await;
    let (stdout, _) = curl(&[
        "-H",
        "X-Probe: 1",
        &format!("http://{addr}/first"),
        &format!("http://{addr}/second"),
    ])
    .await;
    assert_eq!(stdout, "path=/firstpath=/second");
    let summaries = task.await.unwrap();
    assert_eq!(summaries[0].exchanges, 2);
    assert_eq!(summaries[0].end, EndReason::ClientClosed);
    // curl's own header order and casing reach the handler untouched.
    let r = h.inputs()[0].request().unwrap().clone();
    let names: Vec<String> = r
        .head
        .headers
        .iter()
        .map(|f| String::from_utf8_lossy(&f.name).into_owned())
        .collect();
    assert_eq!(names, ["Host", "User-Agent", "Accept", "X-Probe"]);
    assert!(r.anomalies.is_empty(), "{:?}", r.anomalies);
}

#[tokio::test]
async fn curl_chunked_upload_with_100_continue() {
    if !curl_available() {
        return;
    }
    let h = TestHandler::with_before_body(
        |i| {
            let r = i.request().unwrap();
            let body = r.body.data.to_vec();
            ResponsePlan::message(
                Message::new("HTTP/1.1 201 Created")
                    .header("Content-Length", body.len().to_string())
                    .body(body),
            )
        },
        |_, _, info| {
            if info.expect_continue {
                BodyAction::Read {
                    interim: vec![Interim {
                        delay_ms: 0,
                        payload: Payload::Message(Message::new("HTTP/1.1 100 Continue")),
                    }],
                }
            } else {
                BodyAction::read()
            }
        },
    );
    let (addr, task) = server(h.clone(), 1).await;
    let (stdout, _) = curl(&[
        "-H",
        "Transfer-Encoding: chunked",
        "-H",
        "Expect: 100-continue",
        "--data-binary",
        "hello chunked world",
        "-w",
        " %{http_code}",
        &format!("http://{addr}/upload"),
    ])
    .await;
    assert_eq!(stdout, "hello chunked world 201");
    task.await.unwrap();
    let r = h.inputs()[0].request().unwrap().clone();
    assert!(r.expect_continue);
    assert_eq!(r.body.framing, BodyFraming::Chunked);
    assert!(r.body.complete);
    assert!(r.body.raw.ends_with(b"0\r\n\r\n"));
    assert!(
        h.events()
            .iter()
            .any(|e| matches!(e, HttpEvent::InterimSent { complete: true, .. }))
    );
}

#[tokio::test]
async fn curl_decodes_structured_chunked_response_with_trailers() {
    if !curl_available() {
        return;
    }
    let h = TestHandler::new(|_| {
        ResponsePlan::message(
            Message::new("HTTP/1.1 200 OK")
                .header("Transfer-Encoding", "chunked")
                .header("Trailer", "X-Sum")
                .with_body(BodySpec::Chunked(ChunkedSpec {
                    chunks: vec![
                        ChunkSpec {
                            data: "part one, ".into(),
                            ..ChunkSpec::default()
                        },
                        ChunkSpec {
                            delay_ms: 50,
                            ext: ";x=1".into(),
                            data: "part two".into(),
                            ..ChunkSpec::default()
                        },
                    ],
                    last: LastChunkSpec {
                        trailers: vec![HeaderSpec::field("X-Sum", "42")],
                        ..LastChunkSpec::default()
                    },
                    hex_case: HexCase::Upper,
                    size_width: 0,
                })),
        )
        .then(After::Close)
    });
    let (addr, task) = server(h, 1).await;
    let (stdout, _) = curl(&[&format!("http://{addr}/chunked")]).await;
    assert_eq!(stdout, "part one, part two");
    let s = task.await.unwrap();
    assert_eq!(
        s[0].end,
        EndReason::Plan {
            after: After::Close
        }
    );
}
