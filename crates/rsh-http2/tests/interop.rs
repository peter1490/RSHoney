//! Interoperability with real clients over TCP on ephemeral ports: the `h2` crate and
//! `/usr/bin/curl` (skipped when curl or its HTTP/2 support is missing).

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use common::*;
use rsh_base::ConnInfo;
use rsh_http2::{
    H2Event, H2Persona, PriorityMode, PriorityShare, PushPlacement, PushPolicy, PushPromiseSpec,
    PushRule, Response, ResponsePlan, serve_connection,
};
use tokio::net::{TcpListener, TcpStream};

fn app() -> Arc<TestHandler> {
    TestHandler::new(|r| {
        let path = r
            .path()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        let mut resp = Response::new(200)
            .header("content-type", "text/plain")
            .header("x-path", path.clone())
            .header("x-body-len", r.body.len().to_string());
        resp = match path.as_str() {
            "/big" => resp.body(vec![b'z'; 300_000]),
            "/trailers" => {
                let mut resp = resp.body("with trailers");
                resp.trailers = vec![rf("x-checksum", "abc")];
                resp
            }
            _ => resp.body(format!("hello {path}")),
        };
        ResponsePlan::Respond(resp)
    })
}

/// Accepts connections on an ephemeral port and serves each with the persona.
async fn serve(persona: H2Persona, handler: Arc<TestHandler>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let persona = Arc::new(persona);
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.local = addr;
            let (p, h) = (Arc::clone(&persona), Arc::clone(&handler));
            tokio::spawn(async move {
                let _ = serve_connection(sock, conn, p, h, test_env()).await;
            });
        }
    });
    addr
}

async fn read_body(body: &mut h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("chunk");
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    out
}

async fn h2_client_session(persona: H2Persona) {
    let addr = serve(persona, app()).await;
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(tcp).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.expect("ready");

    // Simple GET.
    let req = http::Request::get("http://decoy.test/hello")
        .body(())
        .expect("req");
    let (resp, _) = client.send_request(req, true).expect("send");
    let resp = resp.await.expect("response");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-path"], "/hello");
    let mut body = resp.into_body();
    assert_eq!(read_body(&mut body).await, b"hello /hello");

    // Large response: needs the client's WINDOW_UPDATEs.
    let req = http::Request::get("http://decoy.test/big")
        .body(())
        .expect("req");
    let (resp, _) = client.send_request(req, true).expect("send");
    let mut body = resp.await.expect("response").into_body();
    assert_eq!(read_body(&mut body).await.len(), 300_000);

    // Large request body: needs the server's WINDOW_UPDATEs.
    let req = http::Request::post("http://decoy.test/upload")
        .body(())
        .expect("req");
    let (resp, mut send) = client.send_request(req, false).expect("send");
    send.reserve_capacity(200_000);
    let payload = Bytes::from(vec![b'u'; 200_000]);
    send.send_data(payload, true).expect("data");
    let resp = resp.await.expect("response");
    assert_eq!(resp.headers()["x-body-len"], "200000");

    // Trailers.
    let req = http::Request::get("http://decoy.test/trailers")
        .body(())
        .expect("req");
    let (resp, _) = client.send_request(req, true).expect("send");
    let mut body = resp.await.expect("response").into_body();
    assert_eq!(read_body(&mut body).await, b"with trailers");
    let trailers = body.trailers().await.expect("trailers").expect("some");
    assert_eq!(trailers["x-checksum"], "abc");

    // Concurrent streams.
    let mut pending = Vec::new();
    for i in 0..3 {
        let req = http::Request::get(format!("http://decoy.test/c{i}"))
            .body(())
            .expect("req");
        let (resp, _) = client.send_request(req, true).expect("send");
        pending.push(resp);
    }
    for (i, resp) in pending.into_iter().enumerate() {
        let resp = resp.await.expect("response");
        assert_eq!(resp.headers()["x-path"], format!("/c{i}").as_str());
    }
}

#[tokio::test]
async fn h2_crate_client_alpha() {
    h2_client_session(alpha()).await;
}

/// Whole bodies arrive intact when the proportional scheduler divides them.
#[tokio::test]
async fn h2_crate_client_proportional_sharing() {
    for priority in [PriorityMode::Rfc7540, PriorityMode::Rfc9218] {
        let mut p = alpha();
        p.data.priority = priority;
        p.data.priority_share = PriorityShare::Proportional;
        h2_client_session(p).await;
    }
}

#[tokio::test]
async fn h2_crate_client_beta() {
    h2_client_session(beta()).await;
}

const CURL: &str = "/usr/bin/curl";

async fn curl_with_http2() -> bool {
    match tokio::process::Command::new(CURL)
        .arg("--version")
        .output()
        .await
    {
        Ok(out) => String::from_utf8_lossy(&out.stdout).contains("HTTP2"),
        Err(_) => false,
    }
}

async fn curl(args: &[&str]) -> String {
    let out = tokio::process::Command::new(CURL)
        .args(["-s", "-i", "--max-time", "10"])
        .args(args)
        .output()
        .await
        .expect("curl runs");
    assert!(out.status.success(), "curl failed: {:?}", out);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
async fn curl_prior_knowledge() {
    if !curl_with_http2().await {
        eprintln!("skipping: {CURL} with HTTP/2 support not available");
        return;
    }
    for persona in [alpha(), beta()] {
        let addr = serve(persona, app()).await;
        let url = format!("http://{addr}/curl");
        let out = curl(&["--http2-prior-knowledge", &url]).await;
        assert!(out.starts_with("HTTP/2 200"), "{out}");
        assert!(out.contains("x-path: /curl"), "{out}");
        assert!(out.ends_with("hello /curl"), "{out}");
        let out = curl(&[
            "--http2-prior-knowledge",
            "--data-binary",
            "0123456789",
            &url,
        ])
        .await;
        assert!(out.contains("x-body-len: 10"), "{out}");
        let big = format!("http://{addr}/big");
        let out = curl(&[
            "--http2-prior-knowledge",
            "-o",
            "/dev/null",
            "-w",
            "%{size_download}",
            &big,
        ])
        .await;
        assert!(out.ends_with("300000"), "{out}");
    }
}

#[tokio::test]
async fn curl_h2c_upgrade() {
    if !curl_with_http2().await {
        eprintln!("skipping: {CURL} with HTTP/2 support not available");
        return;
    }
    let addr = serve(beta(), app()).await;
    let out = curl(&["--http2", &format!("http://{addr}/upgraded")]).await;
    assert!(out.starts_with("HTTP/1.1 101 Switching Protocols"), "{out}");
    assert!(out.contains("HTTP/2 200"), "{out}");
    assert!(out.ends_with("hello /upgraded"), "{out}");
}

/// curl announces `SETTINGS_ENABLE_PUSH = 0`: a persona that pushes promises it nothing.
#[tokio::test]
async fn curl_is_not_pushed_to() {
    if !curl_with_http2().await {
        eprintln!("skipping: {CURL} with HTTP/2 support not available");
        return;
    }
    let mut p = alpha();
    p.push = Some(PushPolicy {
        placement: PushPlacement::BeforeHeaders,
        pseudo_order: [":method", ":scheme", ":authority", ":path"]
            .map(String::from)
            .to_vec(),
        copy_headers: vec![],
        max_per_response: 1,
        max_per_connection: 1,
        urgency: 3,
        incremental: false,
        rules: vec![PushRule {
            path: "/*".into(),
            method: "GET".into(),
            statuses: vec![],
            promises: vec![PushPromiseSpec::get("/style.css")],
        }],
    });
    let h = app();
    let addr = serve(p, Arc::clone(&h)).await;
    let out = curl(&["--http2-prior-knowledge", &format!("http://{addr}/page")]).await;
    assert!(out.ends_with("hello /page"), "{out}");
    assert_eq!(h.requests().len(), 1, "no promised request was made");
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, H2Event::PushPromised { .. }))
    );
}
