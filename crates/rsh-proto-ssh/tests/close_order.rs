//! The order of the messages that end a session comes from the persona, whatever the engine
//! sees first: the end of a program's output, its status, or room in the client's window.
//!
//! The clock is paused, so a sleep in a test returns once the engine has nothing left to do:
//! each order is forced, not waited for.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{HONEY_PASSWORD, HONEY_USER, HoneyPolicy, fixture, host_keys};
use rsh_base::{AuthPolicy, BoxFuture, ConnInfo, Env, TestEnv};
use rsh_proto_ssh::persona::CloseStep;
use rsh_proto_ssh::probe::{Probe, ProbeConfig, build, msg};
use rsh_proto_ssh::wire::Writer;
use rsh_proto_ssh::{
    BackendRefusal, ExitStatus, HostKeySet, SessionBackend, SessionIo, SessionRequest, SshEvent,
    SshHandler, SshPersona,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

const OUTPUT: &[u8] = b"0123456789";
/// What the client's window takes of it at first.
const FIRST: usize = 4;

/// Writes [`OUTPUT`], ends its output, and reports its status once the gate is opened.
struct Gated(Arc<Semaphore>);

impl SessionBackend for Gated {
    fn start(
        &self,
        _request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let SessionIo {
            mut stdout,
            mut stderr,
            ..
        } = io;
        let gate = Arc::clone(&self.0);
        Ok(Box::pin(async move {
            let _ = stdout.write_all(OUTPUT).await;
            let _ = stdout.shutdown().await;
            let _ = stderr.shutdown().await;
            drop((stdout, stderr));
            if let Ok(permit) = gate.acquire().await {
                permit.forget();
            }
            ExitStatus::Code { code: 7 }
        }))
    }
}

struct Handler {
    keys: HostKeySet,
    policy: HoneyPolicy,
    backend: Gated,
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
    fn event(&self, _conn: &ConnInfo, _event: SshEvent) {}
}

/// What the engine sent about the channel: data, then the messages that end it.
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Data(Vec<u8>),
    Eof,
    Status(u32),
    Close,
}

fn sent(packets: &[Vec<u8>]) -> Vec<Sent> {
    packets
        .iter()
        .filter_map(|p| match *p.first()? {
            msg::CHANNEL_DATA => Some(Sent::Data(p.get(9..)?.to_vec())),
            msg::CHANNEL_EOF => Some(Sent::Eof),
            msg::CHANNEL_REQUEST if p.windows(11).any(|w| w == b"exit-status") => Some(
                Sent::Status(u32::from_be_bytes(p.get(p.len() - 4..)?.try_into().ok()?)),
            ),
            msg::CHANNEL_CLOSE => Some(Sent::Close),
            _ => None,
        })
        .collect()
}

/// A client with a command running and a window of [`FIRST`] bytes, its first data read.
struct Running {
    probe: Probe,
    gate: Arc<Semaphore>,
    peer: u32,
}

/// Lets the engine do all it can, then takes what it sent.
async fn settled(probe: &mut Probe) -> Vec<Sent> {
    tokio::time::sleep(Duration::from_secs(1)).await;
    let packets = probe
        .recv_idle(Duration::from_millis(10), Duration::from_secs(1))
        .await;
    sent(&packets)
}

async fn running(persona: &SshPersona, permits: usize) -> Running {
    let gate = Arc::new(Semaphore::new(permits));
    let handler = Arc::new(Handler {
        keys: host_keys(),
        policy: HoneyPolicy::default(),
        backend: Gated(Arc::clone(&gate)),
    });
    let (client, server) = tokio::io::duplex(1 << 20);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 3));
    tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona.clone()),
        handler,
        Arc::clone(&env),
    ));
    let mut probe = Probe::new(Box::new(client), "close-order", ProbeConfig::default(), env);
    probe.handshake().await.expect("handshake");
    assert!(probe.userauth_service().await);
    let login = build::auth_password(HONEY_USER, "ssh-connection", HONEY_PASSWORD);
    let answer = probe.userauth(&login).await;
    assert_eq!(
        answer.as_ref().and_then(|a| a.first()),
        Some(&msg::USERAUTH_SUCCESS)
    );
    let window = u32::try_from(FIRST).expect("small");
    let open = build::open_session(0, window, 32_768);
    probe.send(&open).await.expect("open");
    let confirmation = probe
        .recv_until(&[msg::CHANNEL_OPEN_CONFIRMATION], Duration::from_secs(5))
        .await
        .expect("channel");
    let peer = u32::from_be_bytes(confirmation[5..9].try_into().expect("number"));
    probe.send(&build::exec(peer, "run")).await.expect("exec");
    let first = settled(&mut probe).await;
    assert_eq!(first, [Sent::Data(OUTPUT[..FIRST].to_vec())]);
    Running { probe, gate, peer }
}

impl Running {
    async fn make_room(&mut self) {
        let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
        w.u32(self.peer).u32(100);
        self.probe.send(&w.into_vec()).await.expect("adjust");
    }
}

fn rest() -> Sent {
    Sent::Data(OUTPUT[FIRST..].to_vec())
}

fn persona(order: &[CloseStep]) -> SshPersona {
    let mut persona = fixture("illustrative-modern.yaml");
    let session = &mut persona.connection.session;
    session.close_orders = Vec::new();
    session.close_sequence = order.to_vec();
    session.close_sequence_pty = None;
    persona
}

#[tokio::test(start_paused = true)]
async fn the_close_order_is_the_persona_s_whatever_comes_first() {
    for (order, ending) in [
        (
            [CloseStep::Eof, CloseStep::ExitStatus, CloseStep::Close],
            [Sent::Eof, Sent::Status(7), Sent::Close],
        ),
        (
            [CloseStep::ExitStatus, CloseStep::Eof, CloseStep::Close],
            [Sent::Status(7), Sent::Eof, Sent::Close],
        ),
    ] {
        let persona = persona(&order);
        let whole: Vec<Sent> = std::iter::once(rest()).chain(ending).collect();

        // The output has ended and left the engine, the status comes later: the end of the
        // output alone sends nothing.
        let mut c = running(&persona, 0).await;
        c.make_room().await;
        assert_eq!(settled(&mut c.probe).await, [rest()], "{order:?}");
        c.gate.add_permits(1);
        assert_eq!(settled(&mut c.probe).await, whole[1..], "{order:?}");

        // The status is in while output still waits for the window.
        let mut c = running(&persona, 0).await;
        c.gate.add_permits(1);
        assert_eq!(settled(&mut c.probe).await, [], "{order:?}");
        c.make_room().await;
        assert_eq!(settled(&mut c.probe).await, whole, "{order:?}");

        // The program writes, ends and reports before the engine has taken any of its
        // output.
        let mut c = running(&persona, 1).await;
        c.make_room().await;
        assert_eq!(settled(&mut c.probe).await, whole, "{order:?}");

        // Both are there before the engine runs again, sent and reported in either order.
        for adjust_first in [true, false] {
            let mut c = running(&persona, 0).await;
            if adjust_first {
                c.make_room().await;
                c.gate.add_permits(1);
            } else {
                c.gate.add_permits(1);
                c.make_room().await;
            }
            assert_eq!(
                settled(&mut c.probe).await,
                whole,
                "{order:?} {adjust_first}"
            );
        }
    }
}
