//! Over TCP: a server that reads its control connection a line at a time resets it when it
//! closes with input unread (`PROVENANCE.md`, T-close). The engine reports the case in
//! [`rsh_proto_ftp::FtpSummary::reset_connection`]; the owner of the socket performs it.

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/net.rs"]
mod net;
#[path = "parity/scenario.rs"]
mod scenario;

use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, SystemEnv};
use rsh_proto_ftp::{
    DataChannelProvider, DataError, FtpServices, MemoryFs, PassiveListener, PassiveRequest,
    serve_connection,
};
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

struct Passive(TcpListener);

impl PassiveListener for Passive {
    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr().expect("address")
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            let (s, a) = self
                .0
                .accept()
                .await
                .map_err(|e| DataError::Io(e.to_string()))?;
            Ok((Box::new(s) as BoxedIo, a))
        })
    }
}

struct Loopback;

impl DataChannelProvider for Loopback {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let l = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| DataError::Io(e.to_string()))?;
            Ok(Box::new(Passive(l)) as Box<dyn PassiveListener>)
        })
    }
}

/// ProFTPD's `DenyFilter` refuses a command and gives up the passive port. A data connection
/// made before it sees the end of the stream, as with the reference, not a reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_command_ends_the_waiting_data_connection_without_a_reset() {
    let dir = engine::fixtures("captured-proftpd-1.3.8c");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.expect("accept");
        let fs = MemoryFs::from_seed(&engine::seed_at(&dir.join("fs.yaml"))).expect("seed");
        let services = FtpServices::new(Arc::new(fs))
            .with_auth_policy(Arc::new(engine::LabAccounts))
            .with_data_channels(Arc::new(Loopback))
            .with_unix_identities(engine::identities());
        let conn = ConnInfo {
            peer,
            ..ConnInfo::for_test()
        };
        let persona = engine::persona_at(&dir.join("persona.yaml"));
        let _ = serve_connection(
            sock,
            conn,
            Arc::new(persona),
            Arc::new(services),
            Arc::new(SystemEnv::new()),
        )
        .await;
    });
    let client = tokio::task::spawn_blocking(move || {
        let mut c = std::net::TcpStream::connect(addr).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut lines = std::io::BufReader::new(c.try_clone().expect("duplicate"));
        let mut ask = |send: &str| {
            c.write_all(send.as_bytes()).expect("send");
            let mut line = String::new();
            lines.read_line(&mut line).expect("reply");
            line
        };
        assert!(ask("").starts_with("220 "));
        assert!(ask("USER jsmith\r\n").starts_with("331 "));
        assert!(ask("PASS Northwind2026!\r\n").starts_with("230 "));
        let pasv = ask("PASV\r\n");
        let numbers: Vec<u16> = pasv
            .split(['(', ')'])
            .nth(1)
            .expect("address in the reply")
            .split(',')
            .map(|n| n.parse().expect("number"))
            .collect();
        let port = numbers[4] * 256 + numbers[5];
        let mut data = std::net::TcpStream::connect(("127.0.0.1", port)).expect("data");
        data.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        assert_eq!(
            ask("LIST r*/st*\r\n"),
            "550 r*/st*: Forbidden command argument\r\n"
        );
        let mut got = Vec::new();
        data.read_to_end(&mut got)
            .expect("the end of the stream, not a reset");
        assert!(got.is_empty());
        let _ = ask("QUIT\r\n");
    });
    client.await.expect("client");
    server.await.expect("server");
}
