//! The async bridge: two stacks, each driven by its own task, joined by an in-memory link.
//! Connections are used through `rsh_base::Io`.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{Env, Io, SystemEnv, Transport};
use rsh_netstack::bridge::{
    BridgeConfig, ChannelObserver, MemPacketIo, NetError, NetStack, NoopObserver,
};
use rsh_netstack::persona::NetPersona;
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::{HostConfig, NetEvent, Stack, StackConfig, StackLimits, Surface};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const A: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);
const PORT: u16 = 8080;
const UDP_A: u16 = 5000;
const UDP_B: u16 = 53;
const LIMIT: Duration = Duration::from_secs(30);

fn stack(env: &Arc<dyn Env>, persona: &str, addr: Ipv4Addr, tcp: &[u16], udp: &[u16]) -> Stack {
    stack_of(env, common::persona(persona), addr, tcp, udp)
}

fn stack_of(
    env: &Arc<dyn Env>,
    persona: NetPersona,
    addr: Ipv4Addr,
    tcp: &[u16],
    udp: &[u16],
) -> Stack {
    Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: IpAddr::V4(addr),
                persona: Arc::new(persona),
                surface: Surface {
                    tcp: PortTable {
                        open: PortSet::of(tcp),
                        ..PortTable::default()
                    },
                    udp: PortTable {
                        open: PortSet::of(udp),
                        ..PortTable::default()
                    },
                    ..Surface::default()
                },
                uptime_at_origin: Duration::from_secs(5000),
            }],
            limits: StackLimits::default(),
        },
        env.clone(),
    )
    .expect("stack")
}

struct Pair {
    a: NetStack,
    b: NetStack,
    events_b: mpsc::Receiver<NetEvent>,
}

fn pair() -> Pair {
    pair_with(common::persona("illustrative-beta"))
}

fn pair_with(listener: NetPersona) -> Pair {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let (dev_a, dev_b) = MemPacketIo::pair(4096);
    let (a, _) = NetStack::spawn(
        stack(&env, "illustrative-alpha", A, &[], &[UDP_A]),
        dev_a,
        env.clone(),
        Arc::new(NoopObserver),
        BridgeConfig::default(),
    );
    let (tx, events_b) = mpsc::channel(1024);
    let (b, _) = NetStack::spawn(
        stack_of(&env, listener, B, &[PORT], &[UDP_B]),
        dev_b,
        env,
        Arc::new(ChannelObserver(tx)),
        BridgeConfig::default(),
    );
    Pair { a, b, events_b }
}

/// A protocol engine sees only `rsh_base::Io`: read everything, answer with its length and
/// the bytes reversed, then close.
async fn serve(mut io: impl Io) -> std::io::Result<usize> {
    let mut got = Vec::new();
    io.read_to_end(&mut got).await?;
    io.write_all(format!("{}\n", got.len()).as_bytes()).await?;
    got.reverse();
    io.write_all(&got).await?;
    io.shutdown().await?;
    Ok(got.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridged_stacks_exchange_data_through_io() {
    let mut p = pair();
    let mut listener = p.b.listen(PORT).await.expect("listen");
    let server = tokio::spawn(async move {
        let stream = listener.accept().await.expect("accept");
        let info = stream.conn_info("decoy-1", "session-1");
        assert_eq!(info.peer, SocketAddr::from((A, 40_000)));
        assert_eq!(info.local, SocketAddr::from((B, PORT)));
        assert_eq!(info.transport, Transport::Tcp);
        let syn = stream.client_syn().cloned().expect("client SYN");
        assert_eq!(syn.ip.ttl, 128);
        serve(stream).await
    });

    let mut client = timeout(
        LIMIT,
        p.a.connect(SocketAddr::from((A, 40_000)), SocketAddr::from((B, PORT))),
    )
    .await
    .expect("in time")
    .expect("connect");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let writer = {
        let data = data.clone();
        async move {
            client.write_all(&data).await?;
            client.shutdown().await?;
            let mut back = Vec::new();
            client.read_to_end(&mut back).await?;
            Ok::<_, std::io::Error>(back)
        }
    };
    let back = timeout(LIMIT, writer).await.expect("in time").expect("io");
    let n = timeout(LIMIT, server)
        .await
        .expect("in time")
        .expect("join")
        .expect("serve");
    assert_eq!(n, data.len());
    let header = format!("{}\n", data.len());
    assert_eq!(&back[..header.len()], header.as_bytes());
    let mut reversed = data.clone();
    reversed.reverse();
    assert!(back[header.len()..] == reversed[..]);

    // The observer saw the client's SYN and the connection's life.
    let mut saw_syn = false;
    let mut saw_established = false;
    while let Ok(Some(e)) = timeout(Duration::from_millis(200), p.events_b.recv()).await {
        match e {
            NetEvent::ClientSyn(s) => saw_syn |= s.ip.ttl == 128 && s.mss == Some(1460),
            NetEvent::Established(_) => saw_established = true,
            _ => {}
        }
    }
    assert!(saw_syn && saw_established);
}

#[tokio::test]
async fn listen_requires_an_open_free_port() {
    let p = pair();
    assert!(matches!(p.b.listen(9).await, Err(NetError::PortNotOpen(9))));
    let _l = p.b.listen(PORT).await.expect("listen");
    assert!(matches!(
        p.b.listen(PORT).await,
        Err(NetError::PortInUse(PORT))
    ));
}

#[tokio::test]
async fn connect_to_a_closed_port_is_refused() {
    let p = pair();
    let r = timeout(
        LIMIT,
        p.a.connect(SocketAddr::from((A, 40_001)), SocketAddr::from((B, 9))),
    )
    .await
    .expect("in time");
    assert!(r.is_err(), "RST from a closed port refuses the connection");
}

#[tokio::test]
async fn udp_datagrams_cross_the_bridge() {
    let p = pair();
    let mut sa = p.a.bind_udp(UDP_A).await.expect("bind a");
    let mut sb = p.b.bind_udp(UDP_B).await.expect("bind b");
    sa.send_to(
        SocketAddr::from((A, UDP_A)),
        SocketAddr::from((B, UDP_B)),
        Bytes::from_static(b"query"),
    )
    .await
    .expect("send");
    let d = timeout(LIMIT, sb.recv())
        .await
        .expect("in time")
        .expect("datagram");
    assert_eq!(&d.payload[..], b"query");
    assert_eq!(d.remote, SocketAddr::from((A, UDP_A)));
    sb.send_to(d.local, d.remote, Bytes::from_static(b"answer"))
        .await
        .expect("send");
    let r = timeout(LIMIT, sa.recv())
        .await
        .expect("in time")
        .expect("datagram");
    assert_eq!(&r.payload[..], b"answer");
}

#[tokio::test]
async fn dropping_a_stream_closes_the_connection_and_shutdown_stops_streams() {
    let p = pair();
    let mut listener = p.b.listen(PORT).await.expect("listen");
    let mut client = timeout(
        LIMIT,
        p.a.connect(SocketAddr::from((A, 40_002)), SocketAddr::from((B, PORT))),
    )
    .await
    .expect("in time")
    .expect("connect");
    let server = timeout(LIMIT, listener.accept())
        .await
        .expect("in time")
        .expect("accept");
    drop(server);
    let mut buf = [0u8; 8];
    let r = timeout(LIMIT, client.read(&mut buf))
        .await
        .expect("in time");
    assert!(
        matches!(r, Ok(0)) || r.is_err(),
        "peer sees EOF or reset: {r:?}"
    );

    p.a.shutdown().await;
    let w = timeout(LIMIT, async {
        loop {
            if let Err(e) = client.write_all(b"x").await {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("in time");
    assert_eq!(w.kind(), std::io::ErrorKind::BrokenPipe);
}

/// Ordinary bytes queued before urgent ones are sent first, and the urgent pointer then
/// designates the last urgent byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn urgent_data_crosses_the_bridge_in_order() {
    let p = pair();
    let mut listener = p.b.listen(PORT).await.expect("listen");
    let server = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.expect("read");
        got
    });
    let mut client = timeout(
        LIMIT,
        p.a.connect(SocketAddr::from((A, 40_001)), SocketAddr::from((B, PORT))),
    )
    .await
    .expect("in time")
    .expect("connect");
    let before = vec![b'a'; 40_000];
    client.write_all(&before).await.expect("write");
    assert_eq!(client.send_urgent(b"XYZ").await.expect("urgent"), 3);
    assert_eq!(client.send_urgent(b"").await.expect("empty"), 0);
    client.write_all(b"tail").await.expect("write");
    client.shutdown().await.expect("shutdown");
    assert!(client.send_urgent(b"late").await.is_err());

    let got = timeout(LIMIT, server)
        .await
        .expect("in time")
        .expect("join");
    // Both fixtures keep urgent data inline.
    let mut expected = before;
    expected.extend_from_slice(b"XYZtail");
    assert_eq!(got, expected);
}

/// A read stops where an urgent byte was taken out of the stream, although the bridge joins
/// the stack's reads into one buffer (`urgent/middle` of the captured persona).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_stops_at_the_urgent_mark() {
    let mut persona = common::persona("illustrative-beta");
    persona.tcp.connection.urgent.out_of_band = true;
    persona.tcp.connection.urgent.read_stops_at_mark = true;
    let p = pair_with(persona);
    let mut listener = p.b.listen(PORT).await.expect("listen");
    let (sent, arrived) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut stream = listener.accept().await.expect("accept");
        arrived.await.expect("client");
        // Give the data time to reach the stream's buffer before the first read.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut reads = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = stream.read(&mut buf).await.expect("read");
            if n == 0 {
                return (reads, stream.take_urgent());
            }
            reads.push(buf[..n].to_vec());
        }
    });
    let mut client = timeout(
        LIMIT,
        p.a.connect(SocketAddr::from((A, 40_002)), SocketAddr::from((B, PORT))),
    )
    .await
    .expect("in time")
    .expect("connect");
    client.write_all(b"ab").await.expect("write");
    client.send_urgent(b"X").await.expect("urgent");
    client.write_all(b"cde").await.expect("write");
    client.shutdown().await.expect("shutdown");
    sent.send(()).expect("server");

    let (reads, urgent) = timeout(LIMIT, server)
        .await
        .expect("in time")
        .expect("join");
    assert_eq!(
        reads.first().map(Vec::as_slice),
        Some(&b"ab"[..]),
        "{reads:?}"
    );
    assert_eq!(reads.concat(), b"abcde");
    assert_eq!(urgent, Some(b'X'));
}
