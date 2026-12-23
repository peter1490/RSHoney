//! The `svcctl` pipe through the whole engine: rights by principal, the start of a service a
//! client created (persona, handler, a handler that does not answer in time), and what is
//! recorded. The same pipes against real clients are in `docker_admin.rs`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, ConnInfo, TestEnv, TokenExchangeFactory};
use rsh_proto_smb::{
    BasicHandler, ServiceStart, SessionPrincipal, SmbEvent, SmbFilesystem, SmbHandler, SmbPersona,
    serve_connection,
};
use uuid::Uuid;

/// A handler behind which a "twin" answers the starts of services.
struct Twin {
    inner: BasicHandler,
    answer: Option<u32>,
    delay: Duration,
    starts: Arc<Mutex<Vec<ServiceStart>>>,
}

impl SmbHandler for Twin {
    fn event(&self, conn: &ConnInfo, event: SmbEvent) {
        self.inner.event(conn, event);
    }

    fn token_exchange(&self) -> &dyn TokenExchangeFactory {
        self.inner.token_exchange()
    }

    fn filesystem(
        &self,
        share: &str,
        session: &SessionPrincipal,
    ) -> Option<Arc<dyn SmbFilesystem>> {
        self.inner.filesystem(share, session)
    }

    fn start_service<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        start: &'a ServiceStart,
    ) -> BoxFuture<'a, Option<u32>> {
        self.starts.lock().push(start.clone());
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.answer
        })
    }
}

struct Pipe {
    client: Client,
    fid: [u8; 16],
    events: Events,
    starts: Arc<Mutex<Vec<ServiceStart>>>,
    call_id: u32,
}

/// The stub of a response, or the status of a fault.
type Answer = Result<Vec<u8>, u32>;

impl Pipe {
    /// `honey` logged on, `svcctl` open and bound.
    async fn open(persona: SmbPersona, answer: Option<u32>, delay: Duration) -> Self {
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let starts = Arc::new(Mutex::new(Vec::new()));
        let inner = BasicHandler::new(Arc::new(FakeAuth))
            .with_sink(Arc::new(move |_c, e| sink.lock().push(e)));
        let handler = Twin {
            inner,
            answer,
            delay,
            starts: starts.clone(),
        };
        let (a, b) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_connection(
            b,
            ConnInfo::for_test(),
            Arc::new(persona),
            Arc::new(handler),
            Arc::new(TestEnv::default()),
        ));
        let mut client = Client::new(a);
        client.negotiate(&[0x0210]).await;
        assert_eq!(client.login(HONEY_USER, HONEY_PASS, None).await.status(), 0);
        assert_eq!(client.tree_connect("IPC$").await.status(), 0);
        let open = client.open("svcctl", 0x0012_019F, 0).await;
        assert_eq!(open.status(), 0);
        let mut pipe = Self {
            client,
            fid: open.file_id(),
            events,
            starts,
            call_id: 1,
        };
        let svcctl = Uuid::from_u128(0x367abb81_9844_35f1_ad32_98f038001003);
        let mut bind = Vec::new();
        bind.extend_from_slice(&4280u16.to_le_bytes());
        bind.extend_from_slice(&4280u16.to_le_bytes());
        bind.extend_from_slice(&0u32.to_le_bytes());
        bind.extend_from_slice(&[1, 0, 0, 0, 0, 0, 1, 0]);
        bind.extend_from_slice(&svcctl.to_bytes_le());
        bind.extend_from_slice(&2u32.to_le_bytes());
        bind.extend_from_slice(&NDR);
        bind.extend_from_slice(&2u32.to_le_bytes());
        let ack = pipe.transceive(rpc_header(11, 1, &bind)).await;
        assert_eq!(ack[2], 12, "bind_ack");
        pipe
    }

    async fn transceive(&mut self, pdu: Vec<u8>) -> Vec<u8> {
        let body = Client::ioctl_body(self.fid, 0x0011_C017, &pdu, 4280);
        let r = self.client.call(cmd::IOCTL, &body).await;
        assert_eq!(r.status(), 0);
        r.ioctl_output()
    }

    async fn call(&mut self, opnum: u16, stub: &[u8]) -> Answer {
        self.call_id += 1;
        let mut body = Vec::new();
        body.extend_from_slice(&(stub.len() as u32).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&opnum.to_le_bytes());
        body.extend_from_slice(stub);
        let out = self.transceive(rpc_header(0, self.call_id, &body)).await;
        match out[2] {
            2 => Ok(out[24..].to_vec()),
            _ => Err(le32(&out, 24)),
        }
    }

    /// `ROpenSCManagerW`: the status and the handle.
    async fn manager(&mut self, access: u32) -> (u32, Vec<u8>) {
        let mut s = vec![0; 8];
        s.extend_from_slice(&access.to_le_bytes());
        let out = self.call(15, &s).await.expect("no fault");
        (le32(&out, 20), out[..20].to_vec())
    }

    /// `RCreateServiceW` of an own-process, demand-start service: the status and the handle.
    async fn create(&mut self, manager: &[u8], name: &str, command: &str) -> (u32, Vec<u8>) {
        let mut s = manager.to_vec();
        ndr_wstr(&mut s, name);
        pad(&mut s);
        for v in [0, 0x000F_01FF, 0x10, 3, 0] {
            s.extend_from_slice(&u32::to_le_bytes(v));
        }
        ndr_wstr(&mut s, command);
        pad(&mut s);
        // Group, tag, dependencies and their size, account, password and its size.
        s.extend_from_slice(&[0; 28]);
        let out = self.call(12, &s).await.expect("no fault");
        (le32(&out, 24), out[4..24].to_vec())
    }

    async fn start(&mut self, service: &[u8]) -> u32 {
        let mut s = service.to_vec();
        s.extend_from_slice(&[0; 8]);
        let out = self.call(19, &s).await.expect("no fault");
        le32(&out, 0)
    }

    /// `dwCurrentState` of `RQueryServiceStatus`.
    async fn state(&mut self, service: &[u8]) -> u32 {
        let out = self.call(6, service).await.expect("no fault");
        le32(&out, 4)
    }
}

fn pad(s: &mut Vec<u8>) {
    while !s.len().is_multiple_of(4) {
        s.push(0);
    }
}

/// The overlay with `honey` as the administrator and a start status of its own.
fn persona_of(administrator: bool) -> SmbPersona {
    let mut p = admin_persona();
    if administrator {
        p.rpc.administrators = vec![format!("retail\\{HONEY_USER}")];
    }
    let services = p.rpc.services.as_mut().expect("services");
    services.start.foreign_status = 2;
    services.start.handler_wait_ms = 100;
    p
}

#[tokio::test]
async fn a_principal_without_rights_is_refused_where_the_manager_is_opened() {
    let mut p = Pipe::open(persona_of(false), None, Duration::ZERO).await;
    let (status, handle) = p.manager(0x000F_003F).await;
    assert_eq!((status, handle), (5, vec![0; 20]));
    // What every session may do still works.
    let (status, handle) = p.manager(0x0000_0005).await;
    assert_eq!(status, 0);
    // Without the right to create, the create is refused and recorded.
    let (status, _) = p.create(&handle, "x", "cmd.exe").await;
    assert_eq!(status, 5);
    assert!(p.events.lock().iter().any(|e| matches!(
        e,
        SmbEvent::ServiceConfig { status: 5, command_line, .. } if command_line == "cmd.exe"
    )));
}

#[tokio::test]
async fn a_start_is_answered_by_the_handler_then_the_persona() {
    // The handler, the persona when the handler does not say, and the persona's time-out when
    // the handler takes too long.
    for (answer, delay, status, state) in [
        (Some(0), Duration::ZERO, 0, 4),
        (Some(1234), Duration::ZERO, 1234, 1),
        (None, Duration::ZERO, 2, 1),
        (Some(0), Duration::from_secs(30), 1053, 1),
    ] {
        let mut p = Pipe::open(persona_of(true), answer, delay).await;
        let (_, manager) = p.manager(0x000F_003F).await;
        let (created, service) = p.create(&manager, "svc", "C:\\x.exe -k").await;
        assert_eq!(created, 0);
        assert_eq!(p.start(&service).await, status, "{answer:?} {delay:?}");
        assert_eq!(p.state(&service).await, state);
        let starts = p.starts.lock();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].name, "svc");
        assert_eq!(starts[0].command_line, "C:\\x.exe -k");
        assert_eq!(
            starts[0].principal.principal.as_deref(),
            Some("RETAIL\\honey")
        );
        assert!(p.events.lock().iter().any(|e| matches!(
            e,
            SmbEvent::ServiceControl { operation, status: s, .. }
                if operation == "start" && *s == status
        )));
    }
}

#[tokio::test]
async fn faults_and_unknown_operations_leave_the_pipe_usable() {
    let mut p = Pipe::open(persona_of(true), None, Duration::ZERO).await;
    assert!(p.call(60, &[]).await.is_err());
    assert!(p.call(200, &[1, 2, 3]).await.is_err());
    // A stub that does not decode.
    assert!(p.call(15, &[1]).await.is_err());
    assert_eq!(p.manager(0x000F_003F).await.0, 0);
}
