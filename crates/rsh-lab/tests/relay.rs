//! The relay and the loopback bridge the gate's tools reach a decoy through: bytes, half-close
//! and reset must arrive as they were sent, or a tool would judge the path instead of the decoy.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rsh_lab::tools::{LoopbackBridge, Relay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Answers what it read once the client has finished sending; `reset` closes with a reset.
async fn server(reset: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                if reset {
                    let mut one = [0u8; 1];
                    let _ = conn.read(&mut one).await;
                    let _ = conn.set_zero_linger();
                    return;
                }
                let mut got = Vec::new();
                if conn.read_to_end(&mut got).await.is_ok() {
                    let _ = conn.write_all(b"got ").await;
                    let _ = conn.write_all(&got).await;
                }
            });
        }
    });
    addr
}

async fn say(to: SocketAddr, what: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut conn = TcpStream::connect(to).await?;
    conn.write_all(what).await?;
    conn.shutdown().await?;
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await?;
    Ok(answer)
}

#[tokio::test]
async fn a_relay_passes_bytes_and_half_closes_on() {
    let to = server(false).await;
    let relay = Relay::start("127.0.0.1:0".parse().expect("addr"), to)
        .await
        .expect("relay");
    assert_ne!(relay.addr(), to);
    assert_eq!(
        say(relay.addr(), b"hello").await.expect("say"),
        b"got hello"
    );
}

#[tokio::test]
async fn a_relay_passes_a_reset_on() {
    let to = server(true).await;
    let relay = Relay::start("127.0.0.1:0".parse().expect("addr"), to)
        .await
        .expect("relay");
    let mut conn = TcpStream::connect(relay.addr()).await.expect("connect");
    conn.write_all(b"x").await.expect("write");
    let mut answer = Vec::new();
    let e = conn.read_to_end(&mut answer).await.expect_err("a reset");
    assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{e}");
}

#[tokio::test]
async fn a_bridge_listens_elsewhere_and_reaches_the_loopback() {
    let to = server(false).await;
    // Stands for the bridge network's gateway: another address of this host.
    let elsewhere = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    if TcpListener::bind((elsewhere, 0)).await.is_err() {
        eprintln!("SKIPPED: 127.0.0.2 is not an address of this host");
        return;
    }
    let bridge = LoopbackBridge::on(elsewhere, &[to.port()])
        .await
        .expect("bridge");
    assert_eq!(bridge.ports(), [to.port()]);
    let answer = say(SocketAddr::new(elsewhere, to.port()), b"hi")
        .await
        .expect("say");
    assert_eq!(answer, b"got hi");
    // A port already taken on that address is left alone.
    assert!(
        LoopbackBridge::on(elsewhere, &[to.port()]).await.is_none(),
        "bound twice"
    );
    drop(bridge);
}
