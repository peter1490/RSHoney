//! The egress agent's UDP relay against a stand-in gateway on loopback: what reaches it, what
//! is delivered back to the twin, and what is dropped. The transparent sockets themselves are
//! exercised with a real twin in `tests/docker_containment.rs`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsh_twin::udp_relay::{
    Frame, FrameParse, MAGIC, ReplySink, TwinDatagram, UdpRelayCounters, UdpRelayLimits,
    encode_frame, parse_frame, relay_udp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

type Reply = (SocketAddr, SocketAddr, Vec<u8>);

struct Replies(mpsc::UnboundedSender<Reply>);

impl ReplySink for Replies {
    fn reply(&mut self, remote: SocketAddr, twin: SocketAddr, payload: &[u8]) {
        let _ = self.0.send((remote, twin, payload.to_vec()));
    }
}

struct Relay {
    twin: mpsc::Sender<TwinDatagram>,
    replies: mpsc::UnboundedReceiver<Reply>,
    counters: Arc<UdpRelayCounters>,
    task: tokio::task::JoinHandle<()>,
}

fn limits() -> UdpRelayLimits {
    UdpRelayLimits {
        max_datagram: 1_500,
        max_flows: 4,
        queue: 8,
        connect_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_millis(300),
        retry: Duration::from_millis(100),
    }
}

fn start(gateway: SocketAddr, limits: UdpRelayLimits) -> Relay {
    let (twin, inbound) = mpsc::channel(limits.queue);
    let (tx, replies) = mpsc::unbounded_channel();
    let counters = Arc::new(UdpRelayCounters::default());
    let task = tokio::spawn(relay_udp(
        gateway,
        limits,
        inbound,
        Replies(tx),
        counters.clone(),
    ));
    Relay {
        twin,
        replies,
        counters,
        task,
    }
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn datagram(port: u16, remote: &str, payload: &[u8]) -> TwinDatagram {
    TwinDatagram {
        twin: SocketAddr::from(([172, 18, 0, 2], port)),
        remote: addr(remote),
        payload: payload.to_vec(),
    }
}

/// One accepted tunnel, after its magic.
struct Tunnel {
    stream: TcpStream,
    buf: Vec<u8>,
}

async fn accept(listener: &TcpListener) -> Tunnel {
    let (mut stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let mut magic = [0u8; 4];
    timeout(WAIT, stream.read_exact(&mut magic))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(magic, MAGIC);
    Tunnel {
        stream,
        buf: Vec::new(),
    }
}

impl Tunnel {
    async fn frame(&mut self) -> Frame {
        loop {
            match parse_frame(&self.buf, 65_507) {
                FrameParse::Complete { frame, consumed } => {
                    self.buf.drain(..consumed);
                    return frame;
                }
                FrameParse::Invalid(why) => panic!("{why}"),
                FrameParse::NeedMore => {}
            }
            let mut chunk = [0u8; 4096];
            let n = timeout(WAIT, self.stream.read(&mut chunk))
                .await
                .expect("a frame")
                .unwrap();
            assert!(n > 0, "closed");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn answer(&mut self, port: u16, remote: &str, payload: &[u8]) {
        let bytes = encode_frame(port, addr(remote), payload).unwrap();
        self.stream.write_all(&bytes).await.unwrap();
    }

    async fn closed(&mut self) {
        let mut rest = Vec::new();
        timeout(WAIT, self.stream.read_to_end(&mut rest))
            .await
            .expect("the relay keeps the connection")
            .ok();
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn datagrams_keep_their_destination_and_only_their_answers_come_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut relay = start(listener.local_addr().unwrap(), limits());
    // No connection until the twin sends something.
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err()
    );
    relay
        .twin
        .send(datagram(4000, "198.51.100.9:53413", b"one"))
        .await
        .unwrap();
    relay
        .twin
        .send(datagram(4001, "203.0.113.5:123", b"two"))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    assert_eq!(
        tunnel.frame().await,
        Frame {
            port: 4000,
            remote: addr("198.51.100.9:53413"),
            payload: b"one".to_vec()
        }
    );
    assert_eq!(tunnel.frame().await.remote, addr("203.0.113.5:123"));

    // Answers for flows the twin did not open are not delivered: wrong port, wrong address,
    // wrong remote port.
    tunnel.answer(4002, "198.51.100.9:53413", b"x").await;
    tunnel.answer(4000, "198.51.100.10:53413", b"x").await;
    tunnel.answer(4000, "198.51.100.9:53414", b"x").await;
    tunnel.answer(4001, "203.0.113.5:123", b"time").await;
    let (remote, twin, payload) = timeout(WAIT, relay.replies.recv()).await.unwrap().unwrap();
    assert_eq!(remote, addr("203.0.113.5:123"));
    assert_eq!(twin, addr("172.18.0.2:4001"));
    assert_eq!(payload, b"time");
    assert!(relay.replies.try_recv().is_err());
    assert_eq!(relay.counters.unsolicited.load(Ordering::Relaxed), 3);
    assert_eq!(relay.counters.sent.load(Ordering::Relaxed), 2);
    assert_eq!(relay.counters.replies.load(Ordering::Relaxed), 1);

    // The flow table forgets the oldest flow, whose answers are then refused.
    for port in 5000..5004 {
        relay
            .twin
            .send(datagram(port, "192.0.2.1:9", b"f"))
            .await
            .unwrap();
        tunnel.frame().await;
    }
    tunnel.answer(4000, "198.51.100.9:53413", b"late").await;
    tunnel.answer(5003, "192.0.2.1:9", b"new").await;
    let (_, twin, payload) = timeout(WAIT, relay.replies.recv()).await.unwrap().unwrap();
    assert_eq!((twin.port(), payload.as_slice()), (5003, &b"new"[..]));

    drop(relay.twin);
    timeout(WAIT, relay.task).await.unwrap().unwrap();
}

#[tokio::test]
async fn too_large_datagrams_are_dropped() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = start(listener.local_addr().unwrap(), limits());
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", &[0; 1_501]))
        .await
        .unwrap();
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", &[1; 1_500]))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    assert_eq!(tunnel.frame().await.payload, [1; 1_500]);
    assert_eq!(relay.counters.dropped.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn nothing_is_kept_for_a_gateway_that_is_not_there() {
    // A port with nobody listening.
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway = free.local_addr().unwrap();
    drop(free);
    let relay = start(gateway, limits());
    for _ in 0..5 {
        relay
            .twin
            .send(datagram(1, "192.0.2.1:9", b"lost"))
            .await
            .unwrap();
    }
    settle().await;
    assert_eq!(relay.counters.dropped.load(Ordering::Relaxed), 5);
    assert_eq!(relay.counters.sent.load(Ordering::Relaxed), 0);

    // The gateway appears: only what is sent from then on arrives.
    let listener = TcpListener::bind(gateway).await.unwrap();
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", b"kept"))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    assert_eq!(tunnel.frame().await.payload, b"kept");

    // It goes away and comes back: a new tunnel, with its magic.
    drop(tunnel);
    settle().await;
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", b"again"))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    assert_eq!(tunnel.frame().await.payload, b"again");
}

#[tokio::test]
async fn a_gateway_that_talks_nonsense_is_hung_up_on() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut relay = start(listener.local_addr().unwrap(), limits());
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", b"a"))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    tunnel.frame().await;
    tunnel
        .stream
        .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        .await
        .unwrap();
    tunnel.closed().await;
    assert!(relay.replies.try_recv().is_err());

    // An answer over the size limit is nonsense too.
    settle().await;
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", b"b"))
        .await
        .unwrap();
    let mut tunnel = accept(&listener).await;
    tunnel.frame().await;
    tunnel.answer(1, "192.0.2.1:9", &[0; 1_501]).await;
    tunnel.closed().await;
    assert!(relay.replies.try_recv().is_err());
}

#[tokio::test]
async fn a_gateway_that_stops_reading_does_not_stall_the_relay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = start(
        listener.local_addr().unwrap(),
        UdpRelayLimits {
            max_datagram: 65_507,
            ..limits()
        },
    );
    relay
        .twin
        .send(datagram(1, "192.0.2.1:9", b"a"))
        .await
        .unwrap();
    // Accepted and never read again.
    let _tunnel = accept(&listener).await;
    let big = vec![0u8; 60_000];
    timeout(Duration::from_secs(20), async {
        while relay.counters.dropped.load(Ordering::Relaxed) == 0 {
            relay
                .twin
                .send(datagram(1, "192.0.2.1:9", &big))
                .await
                .unwrap();
        }
    })
    .await
    .expect("the write timed out and the relay went on");
}
