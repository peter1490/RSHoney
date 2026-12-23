//! The probe records a server that hangs up while the probe is still sending.

use std::sync::Arc;

use rsh_base::{BoxedIo, SystemEnv};
use rsh_proto_ssh::probe::{Dir, Item, Probe, ProbeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn a_close_noticed_by_a_write_is_recorded() {
    // Holds the probe's identification line but not its KEXINIT: that write is waiting when
    // the server goes away, and fails.
    let (client, mut server) = tokio::io::duplex(64);
    let serve = tokio::spawn(async move {
        server.write_all(b"SSH-2.0-test\r\n").await.expect("line");
        while server.read_u8().await.expect("the probe's line") != b'\n' {}
    });
    let io: BoxedIo = Box::new(client);
    let env = Arc::new(SystemEnv::new());
    let mut probe = Probe::new(io, "close", ProbeConfig::default(), env);
    assert!(probe.handshake().await.is_err());
    serve.await.expect("server");
    assert!(probe.is_closed());
    let server: Vec<Item> = probe
        .into_transcript()
        .entries
        .into_iter()
        .filter(|e| e.dir == Dir::Server)
        .map(|e| e.item)
        .collect();
    assert!(
        matches!(server.as_slice(), [Item::Line { .. }, Item::Eof]),
        "{server:?}"
    );
}
