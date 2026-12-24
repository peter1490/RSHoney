//! Over TCP: a server that reads its control connection a line at a time resets it when it
//! closes with input unread (`PROVENANCE.md`, T-close). The engine reports the case in
//! [`rsh_proto_ftp::FtpSummary::reset_connection`]; the owner of the socket performs it.

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/net.rs"]
mod net;
#[path = "parity/scenario.rs"]
mod scenario;

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, SystemEnv};
use rsh_proto_ftp::{FtpServices, MemoryFs, serve_connection};
use tokio::net::TcpListener;

/// Sends `payload` in one write and returns what the server answered before closing, whether
/// the close was followed by a reset, and what the engine reported.
async fn talk(payload: &'static [u8]) -> (String, bool, bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.expect("accept");
        let handle = socket2::SockRef::from(&sock)
            .try_clone()
            .expect("duplicate");
        let fs = Arc::new(MemoryFs::from_seed(&engine::seed()).expect("seed"));
        let services = Arc::new(FtpServices::new(fs));
        let summary = serve_connection(
            sock,
            ConnInfo::for_test(),
            Arc::new(engine::persona()),
            services,
            Arc::new(SystemEnv::new()),
        )
        .await
        .expect("persona");
        if summary.reset_connection {
            handle.set_linger(Some(Duration::ZERO)).expect("set linger");
        }
        summary.reset_connection
    });
    let client = tokio::task::spawn_blocking(move || {
        let mut c = std::net::TcpStream::connect(addr).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut banner = [0u8; 64];
        let n = c.read(&mut banner).expect("banner");
        assert!(banner[..n].starts_with(b"220 "));
        c.write_all(payload).expect("send");
        let mut got = Vec::new();
        c.read_to_end(&mut got).expect("reply and end of stream");
        // The reset, if any, follows the FIN.
        std::thread::sleep(Duration::from_millis(200));
        let reset = c.take_error().expect("socket error").is_some();
        (String::from_utf8_lossy(&got).into_owned(), reset)
    });
    let (got, reset) = client.await.expect("client");
    let reported = server.await.expect("server");
    (got, reset, reported)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_its_blank_line_is_reset_after_the_reply() {
    let (got, reset, reported) = talk(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(got, "500 HTTP protocol commands not allowed.\r\n");
    assert!(reported);
    assert!(reset);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_line_alone_is_closed_without_a_reset() {
    let (got, reset, reported) = talk(b"GET / HTTP/1.0\r\n").await;
    assert_eq!(got, "500 HTTP protocol commands not allowed.\r\n");
    assert!(!reported);
    assert!(!reset);
}
