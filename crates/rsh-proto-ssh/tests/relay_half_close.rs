//! A forwarding channel handed to a caller's stream (`ForwardPolicy`) is a stream in two
//! directions: either may end while the other goes on, as through a socket of the Golden Lab
//! reference `openssh-10.0p1` (`gap-views.json`, `socket-loop-*`).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{EchoBackend, host_keys};
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, TestEnv};
use rsh_proto_ssh::probe::{AccountPolicy, Probe, ProbeConfig, build, msg};
use rsh_proto_ssh::{
    DirectTcpipRequest, ForwardDecision, ForwardPolicy, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest, SshPersona, SshServices,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const WAIT: Duration = Duration::from_secs(20);

/// Hands the client's `direct-tcpip` channel to `direct`, and grants a remote forward fed
/// by the test.
struct Streams {
    direct: Mutex<Option<DuplexStream>>,
    feed: Mutex<Option<mpsc::Sender<ForwardedConnection>>>,
}

impl ForwardPolicy for Streams {
    fn direct_tcpip<'a>(&'a self, _: &'a DirectTcpipRequest) -> BoxFuture<'a, ForwardDecision> {
        let stream = self.direct.lock().expect("stream").take();
        Box::pin(async move {
            match stream {
                Some(s) => ForwardDecision::Stream(Box::new(s) as BoxedIo),
                None => ForwardDecision::Persona,
            }
        })
    }

    fn tcpip_forward<'a>(
        &'a self,
        _: &'a RemoteForwardRequest,
    ) -> BoxFuture<'a, RemoteForwardDecision> {
        let (feed, connections) = mpsc::channel(1);
        *self.feed.lock().expect("feed") = Some(feed);
        Box::pin(async move {
            RemoteForwardDecision::Accept {
                bound_port: Some(40_123),
                connections,
            }
        })
    }
}

/// An SSH string.
fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&u32::try_from(s.len()).expect("length").to_be_bytes());
    out.extend_from_slice(s);
}

fn number(m: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(m[at..at + 4].try_into().expect("number"))
}

/// The client logged in, and the streams of the server's forward policy.
async fn client() -> (Probe, Arc<Streams>) {
    let persona: SshPersona = serde_yaml_ng::from_str(PERSONA).expect("captured persona");
    let streams = Arc::new(Streams {
        direct: Mutex::new(None),
        feed: Mutex::new(None),
    });
    let policy = AccountPolicy::new(vec![("jsmith".into(), "Northwind2026!".into())]);
    let services = SshServices::new(host_keys(), Arc::new(policy), Arc::new(EchoBackend))
        .with_forward_policy(streams.clone());
    let (near, far) = tokio::io::duplex(1 << 20);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_797_379_200, 3));
    let server_env = Arc::clone(&env);
    tokio::spawn(async move {
        let _ = rsh_proto_ssh::serve_connection(
            far,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(services),
            server_env,
        )
        .await;
    });
    let mut probe = Probe::new(Box::new(near), "half", ProbeConfig::default(), env);
    probe.handshake().await.expect("handshake");
    assert!(probe.userauth_service().await);
    probe
        .userauth(&build::auth_password(
            "jsmith",
            "ssh-connection",
            "Northwind2026!",
        ))
        .await
        .expect("login");
    (probe, streams)
}

async fn next(probe: &mut Probe, wanted: u8) -> Vec<u8> {
    probe
        .recv_until(&[wanted], WAIT)
        .await
        .unwrap_or_else(|| panic!("no message {wanted}"))
}

/// What the far end reads before its own end of the stream.
async fn read_to_end(far: &mut DuplexStream) -> Vec<u8> {
    let mut got = Vec::new();
    tokio::time::timeout(WAIT, far.read_to_end(&mut got))
        .await
        .expect("the far end saw no end")
        .expect("read");
    got
}

async fn read_some(far: &mut DuplexStream, n: usize) -> Vec<u8> {
    let mut got = vec![0; n];
    tokio::time::timeout(WAIT, far.read_exact(&mut got))
        .await
        .expect("nothing reached the far end")
        .expect("read");
    got
}

/// Both directions of the channel `(ours, peer)` and the stream `far`: the far end ends
/// first and still gets what the client sends afterwards, until the client's own EOF.
async fn far_end_ends_first(probe: &mut Probe, peer: u32, mut far: DuplexStream) {
    far.write_all(b"hello").await.expect("write");
    far.shutdown().await.expect("shutdown");
    let data = next(probe, msg::CHANNEL_DATA).await;
    assert_eq!(&data[9..], b"hello");
    next(probe, msg::CHANNEL_EOF).await;
    probe
        .send(&build::data(peer, b"after the far end's EOF"))
        .await
        .expect("send");
    assert_eq!(
        read_some(&mut far, 23).await,
        b"after the far end's EOF".to_vec()
    );
    probe.send(&build::eof(peer)).await.expect("send");
    assert!(read_to_end(&mut far).await.is_empty());
    next(probe, msg::CHANNEL_CLOSE).await;
}

/// The client ends first: the far end sees it and can still answer.
async fn client_ends_first(probe: &mut Probe, peer: u32, mut far: DuplexStream) {
    probe
        .send(&build::data(peer, b"request"))
        .await
        .expect("send");
    probe.send(&build::eof(peer)).await.expect("send");
    assert_eq!(read_to_end(&mut far).await, b"request".to_vec());
    far.write_all(b"answer").await.expect("write");
    let data = next(probe, msg::CHANNEL_DATA).await;
    assert_eq!(&data[9..], b"answer");
    drop(far);
    next(probe, msg::CHANNEL_EOF).await;
    next(probe, msg::CHANNEL_CLOSE).await;
}

async fn open_direct(probe: &mut Probe, streams: &Streams) -> (u32, DuplexStream) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    *streams.direct.lock().expect("stream") = Some(near);
    let mut open = vec![msg::CHANNEL_OPEN];
    string(&mut open, b"direct-tcpip");
    for n in [7u32, 1 << 20, 32_768] {
        open.extend_from_slice(&n.to_be_bytes());
    }
    string(&mut open, b"backend.invalid");
    open.extend_from_slice(&80u32.to_be_bytes());
    string(&mut open, b"127.0.0.1");
    open.extend_from_slice(&5555u32.to_be_bytes());
    probe.send(&open).await.expect("open");
    let confirmation = next(probe, msg::CHANNEL_OPEN_CONFIRMATION).await;
    (number(&confirmation, 5), far)
}

/// The server's number for the channel it opens for a connection on a granted forward.
async fn open_forwarded(probe: &mut Probe, streams: &Streams) -> (u32, DuplexStream) {
    let mut request = vec![msg::GLOBAL_REQUEST];
    string(&mut request, b"tcpip-forward");
    request.push(1);
    string(&mut request, b"127.0.0.1");
    request.extend_from_slice(&0u32.to_be_bytes());
    probe.send(&request).await.expect("request");
    next(probe, msg::REQUEST_SUCCESS).await;
    let (near, far) = tokio::io::duplex(64 * 1024);
    let feed = streams.feed.lock().expect("feed").clone().expect("granted");
    let connection = ForwardedConnection {
        originator: "192.0.2.9".into(),
        originator_port: 40_000,
        stream: Box::new(near),
    };
    feed.send(connection).await.expect("connection");
    let open = next(probe, msg::CHANNEL_OPEN).await;
    let name = usize::try_from(number(&open, 1)).expect("length");
    let server = number(&open, 5 + name);
    let mut confirmation = vec![msg::CHANNEL_OPEN_CONFIRMATION];
    for n in [server, 9, 1 << 20, 32_768] {
        confirmation.extend_from_slice(&n.to_be_bytes());
    }
    probe.send(&confirmation).await.expect("confirmation");
    (server, far)
}

#[tokio::test(start_paused = true)]
async fn a_direct_tcpip_stream_ends_one_direction_at_a_time() {
    let (mut probe, streams) = client().await;
    let (peer, far) = open_direct(&mut probe, &streams).await;
    far_end_ends_first(&mut probe, peer, far).await;

    let (mut probe, streams) = client().await;
    let (peer, far) = open_direct(&mut probe, &streams).await;
    client_ends_first(&mut probe, peer, far).await;
}

#[tokio::test(start_paused = true)]
async fn a_forwarded_tcpip_stream_ends_one_direction_at_a_time() {
    let (mut probe, streams) = client().await;
    let (peer, far) = open_forwarded(&mut probe, &streams).await;
    far_end_ends_first(&mut probe, peer, far).await;

    let (mut probe, streams) = client().await;
    let (peer, far) = open_forwarded(&mut probe, &streams).await;
    client_ends_first(&mut probe, peer, far).await;
}

/// A far end that takes nothing more, but has nothing left to send either: the channel is
/// closed once the client sends.
#[tokio::test(start_paused = true)]
async fn data_for_a_stream_that_is_gone_closes_the_channel() {
    let (mut probe, streams) = client().await;
    let (peer, far) = open_direct(&mut probe, &streams).await;
    drop(far);
    next(&mut probe, msg::CHANNEL_EOF).await;
    probe.send(&build::data(peer, b"x")).await.expect("send");
    next(&mut probe, msg::CHANNEL_CLOSE).await;
}
