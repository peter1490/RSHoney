//! The HTTP/2 readers against real implementations: what the `h2` crate (client and server,
//! with known settings) and `curl` with nghttp2 put on the wire. The curl test skips when
//! curl has no HTTP/2.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use rsh_fingerprint::http2::{
    Http2Limits, http2_fingerprint_from_bytes, parse_client_preface, parse_server_stream,
    server_string,
};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

type Recorded = Arc<Mutex<Vec<u8>>>;

/// Records what one end writes.
struct Tee {
    io: DuplexStream,
    written: Recorded,
}

impl AsyncRead for Tee {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tee {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = r {
            self.written
                .lock()
                .expect("lock")
                .extend_from_slice(&b[..n]);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// One exchange between the `h2` client and server; returns the bytes of each side.
async fn h2_exchange() -> (Vec<u8>, Vec<u8>) {
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let (from_client, from_server): (Recorded, Recorded) = Default::default();
    let client_io = Tee {
        io: client_io,
        written: from_client.clone(),
    };
    let server_io = Tee {
        io: server_io,
        written: from_server.clone(),
    };
    let server = tokio::spawn(async move {
        let mut conn = h2::server::Builder::new()
            .initial_window_size(131_072)
            .max_concurrent_streams(77)
            .max_frame_size(32_768)
            .initial_connection_window_size(1 << 20)
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("server handshake");
        while let Some(request) = conn.accept().await {
            let (_, mut respond) = request.expect("request");
            let response = http::Response::builder()
                .status(200)
                .header("server", "h2-test")
                .header("content-type", "text/plain")
                .body(())
                .expect("response");
            let mut body = respond.send_response(response, false).expect("headers");
            body.send_data(Bytes::from_static(b"ok"), true)
                .expect("data");
        }
    });
    let (client, connection) = h2::client::Builder::new()
        .header_table_size(8192)
        .initial_window_size(98_304)
        .max_frame_size(20_000)
        .initial_connection_window_size(3 << 20)
        .handshake::<_, Bytes>(client_io)
        .await
        .expect("client handshake");
    let driver = tokio::spawn(connection);
    let mut client = client.ready().await.expect("ready");
    let request = http::Request::get("http://decoy.test/path")
        .header("user-agent", "h2-test")
        .header("accept", "*/*")
        .body(())
        .expect("request");
    let (response, _) = client.send_request(request, true).expect("send");
    let mut body = response.await.expect("response").into_body();
    assert_eq!(body.data().await.expect("data").expect("chunk"), "ok");
    drop(client);
    driver.abort();
    let _ = driver.await;
    server.await.expect("server");
    let take = |b: Recorded| b.lock().expect("lock").clone();
    (take(from_client), take(from_server))
}

#[tokio::test]
async fn the_h2_crate_client_is_read_as_configured() {
    let (bytes, _) = h2_exchange().await;
    let p = parse_client_preface(&bytes, &Http2Limits::default()).expect("parses");
    assert!(p.magic && p.complete && p.anomalies.is_empty(), "{p:?}");
    let setting = |id: u16| p.preface.settings.iter().find(|s| s.0 == id).map(|s| s.1);
    assert_eq!(setting(1), Some(8192), "HEADER_TABLE_SIZE");
    assert_eq!(setting(4), Some(98_304), "INITIAL_WINDOW_SIZE");
    assert_eq!(setting(5), Some(20_000), "MAX_FRAME_SIZE");
    assert_eq!(p.preface.window_update, Some((3 << 20) - 65_535));
    let mut pseudo = p.preface.pseudo_headers.clone();
    pseudo.sort();
    assert_eq!(pseudo, [":authority", ":method", ":path", ":scheme"]);
    let value = |name: &str| {
        p.headers
            .iter()
            .find(|h| h.name == name)
            .map(|h| h.value.clone())
    };
    assert_eq!(value(":path").as_deref(), Some("/path"));
    assert_eq!(value("user-agent").as_deref(), Some("h2-test"));
}

#[tokio::test]
async fn the_h2_crate_server_is_read_as_configured() {
    let (_, bytes) = h2_exchange().await;
    let p = parse_server_stream(&bytes, &Http2Limits::default()).expect("parses");
    assert!(p.complete && p.anomalies.is_empty(), "{p:?}");
    let setting = |id: u16| p.settings.iter().find(|s| s.0 == id).map(|s| s.1);
    assert_eq!(setting(3), Some(77), "MAX_CONCURRENT_STREAMS");
    assert_eq!(setting(4), Some(131_072), "INITIAL_WINDOW_SIZE");
    assert_eq!(setting(5), Some(32_768), "MAX_FRAME_SIZE");
    assert_eq!(p.window_update, Some((1 << 20) - 65_535));
    let names: Vec<&str> = p.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, [":status", "server", "content-type"]);
    let s = server_string(&p);
    let frames = s.rsplit('|').next().expect("frames");
    assert!(frames.starts_with("S,"), "{s}");
    assert!(frames.ends_with("H,D/e"), "{s}");
    let f = Registry::default().fingerprints(&Material::Http2ServerBytes {
        bytes: bytes.clone(),
    });
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].kind, FingerprintKind::Http2Server);
    assert_eq!(f[0].raw_string.as_deref(), Some(s.as_str()));
    // The same server again: the same fingerprint.
    let (_, again) = h2_exchange().await;
    let g = Registry::default().fingerprints(&Material::Http2ServerBytes { bytes: again });
    assert_eq!(f[0].value, g[0].value, "{:?}", g[0].raw_string);
    // Cut before the response ends, nothing is indexed.
    assert!(
        Registry::default()
            .fingerprints(&Material::Http2ServerBytes {
                bytes: bytes[..bytes.len() - 1].to_vec()
            })
            .is_empty()
    );
}

/// curl prints the request fields it sends, in order: the reader must find the same ones.
#[tokio::test]
async fn a_curl_preface_is_read_as_curl_reports_it() {
    let version = tokio::process::Command::new("curl")
        .arg("--version")
        .output()
        .await;
    if !version.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP2")) {
        eprintln!("skipping: curl with HTTP/2 support is not available");
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/probe", listener.local_addr().expect("addr"));
    let curl = tokio::spawn(async move {
        tokio::process::Command::new("curl")
            .args([
                "-sv",
                "--http2-prior-knowledge",
                "--max-time",
                "10",
                "-A",
                "probe/1",
            ])
            .arg(&url)
            .output()
            .await
            .expect("curl runs")
    });
    let (mut socket, _) = listener.accept().await.expect("accept");
    let mut bytes = Vec::new();
    let parsed = loop {
        let mut chunk = [0u8; 4096];
        let n = socket.read(&mut chunk).await.expect("read");
        assert!(n > 0, "curl closed before its request");
        bytes.extend_from_slice(&chunk[..n]);
        match parse_client_preface(&bytes, &Http2Limits::default()) {
            Ok(p) if p.complete => break p,
            Ok(_) | Err(rsh_fingerprint::FingerprintError::Truncated(_)) => {}
            Err(e) => panic!("{e}"),
        }
    };
    drop(socket);
    let log = String::from_utf8_lossy(&curl.await.expect("curl").stderr).into_owned();
    // Lines of the form `* [HTTP/2] [1] [name: value]`.
    let reported: Vec<(String, String)> = log
        .lines()
        .filter_map(|l| l.strip_prefix("* [HTTP/2] [1] [")?.strip_suffix(']'))
        .filter_map(|kv| {
            let at = kv.get(1..)?.find(": ")? + 1;
            Some((kv[..at].to_owned(), kv[at + 2..].to_owned()))
        })
        .collect();
    assert!(reported.len() >= 5, "{log}");
    let read: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    assert_eq!(read, reported);
    assert!(parsed.magic && parsed.anomalies.is_empty(), "{parsed:?}");
    assert!(!parsed.preface.settings.is_empty() && parsed.preface.window_update.is_some());
    let f = http2_fingerprint_from_bytes(&bytes, &Http2Limits::default()).expect("fingerprint");
    let akamai = f.raw_string.expect("string");
    let order: Vec<&str> = reported
        .iter()
        .filter(|(n, _)| n.starts_with(':'))
        .map(|(n, _)| &n[1..2])
        .collect();
    assert!(
        akamai.ends_with(&format!("|{}", order.join(","))),
        "{akamai}"
    );
    println!("curl: {akamai}");
}
