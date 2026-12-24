//! What waits for a program or relay that does not read is bounded, however the client
//! treats its window.
//!
//! A server with a grace for overrunning clients starts its count of the excess again with
//! each packet that fits, an empty one included. A client that sends up to the grace, then
//! nothing at all, and again, gets past its window for ever.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, HoneyPolicy, fixture, host_keys};
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo, Env, TestEnv};
use rsh_proto_ssh::persona::WindowOverrun;
use rsh_proto_ssh::probe::{Probe, ProbeConfig, build, msg};
use rsh_proto_ssh::{
    BackendRefusal, DirectTcpipRequest, ExitStatus, ForwardDecision, ForwardPolicy, HostKeySet,
    SessionBackend, SessionIo, SessionRequest, SshEvent, SshHandler, SshPersona,
};
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::sync::{Semaphore, mpsc};

/// The window of a channel here, the pipe in front of its program, and a packet.
const WINDOW: u32 = 65_536;
const PIPE: u32 = 65_536;
const PACKET: usize = 6_000;
/// Excess packets, each followed by an empty one.
const ROUNDS: usize = 600;
/// The far end of a relay takes this much before it is read.
const RELAY_BUFFER: usize = 4_096;

/// Reads nothing until the gate opens, then everything, and says how much it was.
struct Held {
    gate: Arc<Semaphore>,
    read: mpsc::UnboundedSender<u64>,
}

impl SessionBackend for Held {
    fn start(
        &self,
        _request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let SessionIo { mut stdin, .. } = io;
        let gate = Arc::clone(&self.gate);
        let read = self.read.clone();
        Ok(Box::pin(async move {
            if let Ok(permit) = gate.acquire().await {
                permit.forget();
            }
            let mut total = 0u64;
            let mut buf = [0u8; 4096];
            while let Ok(n) = stdin.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            let _ = read.send(total);
            ExitStatus::Code { code: 0 }
        }))
    }
}

/// Connects every `direct-tcpip` channel to a stream the test holds.
struct Relayed(Mutex<Option<DuplexStream>>);

impl ForwardPolicy for Relayed {
    fn direct_tcpip<'a>(
        &'a self,
        _request: &'a DirectTcpipRequest,
    ) -> BoxFuture<'a, ForwardDecision> {
        let stream = self.0.lock().expect("stream").take();
        Box::pin(async move {
            match stream {
                Some(s) => ForwardDecision::Stream(Box::new(s) as BoxedIo),
                None => ForwardDecision::Persona,
            }
        })
    }
}

struct Handler {
    keys: HostKeySet,
    policy: HoneyPolicy,
    backend: Held,
    forward: Arc<Relayed>,
}

impl SshHandler for Handler {
    fn host_keys(&self) -> &HostKeySet {
        &self.keys
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        &self.policy
    }
    fn backend(&self) -> &dyn SessionBackend {
        &self.backend
    }
    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        Some(self.forward.clone())
    }
    fn event(&self, _conn: &ConnInfo, _event: SshEvent) {}
}

fn persona(buffer_bytes: Option<u64>) -> SshPersona {
    let mut p = fixture("illustrative-modern.yaml");
    p.connection.initial_window_size = WINDOW;
    p.connection.max_packet_size = 32_768;
    p.connection.session.window_on_start = None;
    p.connection.program_input_buffer = PIPE;
    p.connection.window_overrun = Some(WindowOverrun {
        grace_percent: 10,
        buffer_bytes,
    });
    p
}

struct Client {
    probe: Probe,
    gate: Arc<Semaphore>,
    read: mpsc::UnboundedReceiver<u64>,
    /// The far end of the relay.
    far: DuplexStream,
}

async fn logged_in(persona: SshPersona) -> Client {
    let gate = Arc::new(Semaphore::new(0));
    let (read_tx, read) = mpsc::unbounded_channel();
    let (near, far) = tokio::io::duplex(RELAY_BUFFER);
    let handler = Arc::new(Handler {
        keys: host_keys(),
        policy: HoneyPolicy::default(),
        backend: Held {
            gate: Arc::clone(&gate),
            read: read_tx,
        },
        forward: Arc::new(Relayed(Mutex::new(Some(near)))),
    });
    let (client, server) = tokio::io::duplex(1 << 20);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 5));
    tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        handler,
        Arc::clone(&env),
    ));
    let mut probe = Probe::new(Box::new(client), "bounds", ProbeConfig::default(), env);
    probe.handshake().await.expect("handshake");
    assert!(probe.userauth_service().await);
    let login = build::auth_password(HONEY_USER, "ssh-connection", HONEY_PASSWORD);
    let answer = probe.userauth(&login).await;
    assert_eq!(
        answer.as_ref().and_then(|a| a.first()),
        Some(&msg::USERAUTH_SUCCESS)
    );
    Client {
        probe,
        gate,
        read,
        far,
    }
}

/// The server's number for a channel just opened.
async fn confirmed(probe: &mut Probe) -> u32 {
    let confirmation = probe
        .recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], Duration::from_secs(5))
        .await
        .expect("channel");
    u32::from_be_bytes(confirmation[5..9].try_into().expect("number"))
}

/// The window, then excess packets with an empty one after each. Returns the bytes sent
/// before the connection was gone, or all of them.
async fn overrun(probe: &mut Probe, channel: u32) -> u64 {
    let mut sent = 0u64;
    let packet = [b'x'; PACKET];
    for _ in 0..WINDOW as usize / PACKET + ROUNDS {
        for data in [&packet[..], &[]] {
            if probe.send(&build::data(channel, data)).await.is_err() || probe.is_closed() {
                return sent;
            }
            sent += data.len() as u64;
        }
        // The server takes each packet before the next one is sent.
        probe
            .recv_idle(Duration::from_millis(1), Duration::from_millis(2))
            .await;
        if probe.is_closed() {
            return sent;
        }
    }
    sent
}

async fn alive(probe: &mut Probe) -> bool {
    let request = build::global_request("keepalive@openssh.com", true, &[]);
    probe.send(&request).await.is_ok()
        && probe
            .recv_until(
                &[msg::REQUEST_FAILURE, msg::REQUEST_SUCCESS],
                Duration::from_secs(5),
            )
            .await
            .is_some()
}

/// The most that may be kept: the window, a pipe and the grace.
const HELD: u64 = WINDOW as u64 + PIPE as u64 + WINDOW as u64 / 10;

#[tokio::test(start_paused = true)]
async fn a_session_keeps_no_more_than_its_window_a_pipe_and_the_grace() {
    let mut c = logged_in(persona(None)).await;
    let open = build::open_session(0, 1 << 20, 32_768);
    c.probe.send(&open).await.expect("open");
    let channel = confirmed(&mut c.probe).await;
    c.probe
        .send(&build::exec(channel, "run"))
        .await
        .expect("exec");
    let sent = overrun(&mut c.probe, channel).await;
    assert!(sent > 20 * HELD, "only {sent} bytes sent");
    assert!(alive(&mut c.probe).await);
    c.probe.send(&build::eof(channel)).await.expect("eof");
    c.gate.add_permits(1);
    let read = c.read.recv().await.expect("the program's count");
    assert!(read <= HELD, "{read} bytes were kept of {sent}");
    // What it could take, it got.
    assert!(read >= u64::from(WINDOW), "{read}");
}

#[tokio::test(start_paused = true)]
async fn a_relay_keeps_no_more_than_its_window_a_pipe_and_the_grace() {
    let mut p = persona(None);
    p.connection.forwarding_window_size = Some(WINDOW);
    let mut c = logged_in(p).await;
    let open = build::open_direct_tcpip(0, "10.0.0.1", 80);
    c.probe.send(&open).await.expect("open");
    let channel = confirmed(&mut c.probe).await;
    let sent = overrun(&mut c.probe, channel).await;
    assert!(sent > 20 * HELD, "only {sent} bytes sent");
    assert!(alive(&mut c.probe).await);
    c.probe.send(&build::eof(channel)).await.expect("eof");
    let mut taken = Vec::new();
    c.far.read_to_end(&mut taken).await.expect("the far end");
    let read = taken.len() as u64;
    // The relay's own copy and the far end's buffer are full besides the queue.
    let most = HELD + RELAY_BUFFER as u64 + 8_192;
    assert!(read <= most, "{read} bytes were kept of {sent}");
    assert!(read >= u64::from(WINDOW), "{read}");
}

#[tokio::test(start_paused = true)]
async fn the_connection_ends_where_the_persona_s_buffer_is_full() {
    const BUFFER: u64 = 1 << 20;
    let mut c = logged_in(persona(Some(BUFFER))).await;
    let open = build::open_session(0, 1 << 20, 32_768);
    c.probe.send(&open).await.expect("open");
    let channel = confirmed(&mut c.probe).await;
    c.probe
        .send(&build::exec(channel, "run"))
        .await
        .expect("exec");
    let sent = overrun(&mut c.probe, channel).await;
    assert!(c.probe.expect_close(Duration::from_secs(5)).await);
    // Beyond a pipe's worth, and not long beyond.
    let full = BUFFER + u64::from(PIPE);
    assert!(
        (full..full + 4 * PACKET as u64).contains(&sent),
        "ended after {sent} bytes"
    );
}
