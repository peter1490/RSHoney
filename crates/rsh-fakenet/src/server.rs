//! The running service: binds the configured sockets, dispatches connections and datagrams
//! to the sink services, and shuts down gracefully.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, BoxedIo, Env, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{ConfigError, FakeNetConfig, GatewayListen, IdleService};
use crate::datagram;
use crate::dns::DnsResponder;
use crate::events::{
    AnomalyKind, Answer, EventContext, FakeNetEvent, PayloadSummary, Protocol, Verdict,
};
use crate::fetch::{
    Dialer, DirectDialer, FetchPolicy, FetchProxy, FetchSetupError, FetchUpstream, Resolver,
    SystemResolver,
};
use crate::http::{self, HttpExit};
use crate::io::{Counted, Counters, Prefixed};
use crate::ntp::NtpResponder;
use crate::proxy::{self, ProxyCommand};
use crate::sinks::{
    Artifact, ArtifactKind, ArtifactSink, DiscardArtifacts, FakeNetObserver, NullObserver,
    SessionDirectory, StaticSessions,
};
use crate::sniff::{Sniffed, read_and_sniff};
use crate::tls::{SinkTls, TlsError, capture_client_hello};
use crate::transparent::{self, OriginalDestination};
use crate::util::{preview, sha256_hex, unix_millis};
use crate::{generic, smtp};

/// What the fake internet reports to and relies on.
#[derive(Clone)]
pub struct FakeNetDeps {
    pub observer: Arc<dyn FakeNetObserver>,
    pub artifacts: Arc<dyn ArtifactSink>,
    pub sessions: Arc<dyn SessionDirectory>,
    /// Real-internet resolver used by the fetch proxy only.
    pub resolver: Arc<dyn Resolver>,
    /// Opens the fetch proxy's TCP connections: to the configured `CONNECT` proxy, or to
    /// origins with `fetch_upstream: direct`. It is never used when no way out is configured.
    pub dialer: Arc<dyn Dialer>,
}

impl Default for FakeNetDeps {
    fn default() -> Self {
        Self {
            observer: Arc::new(NullObserver),
            artifacts: Arc::new(DiscardArtifacts),
            sessions: Arc::new(StaticSessions::new()),
            resolver: Arc::new(SystemResolver),
            dialer: Arc::new(DirectDialer),
        }
    }
}

/// Start-up failure.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("binding {addr} ({what}) failed: {source}")]
    Bind {
        what: &'static str,
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Fetch(#[from] FetchSetupError),
}

/// Addresses actually bound (ports resolved when 0 was configured).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundAddrs {
    pub dns_udp: Vec<SocketAddr>,
    pub dns_tcp: Vec<SocketAddr>,
    pub ntp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub udp: Vec<SocketAddr>,
    /// Gateway listeners (PROXY protocol).
    pub gateway: Vec<SocketAddr>,
}

/// Result of a graceful shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Tasks still running when the grace period ended (they were aborted with the runtime's
    /// cancellation of their sockets).
    pub forced: bool,
}

/// Caps the events one source emits per second so that a flooding twin cannot swamp the
/// event pipeline. Suppressed events are counted and reported on the next admitted one.
#[derive(Debug, Default)]
pub(crate) struct EventBudget {
    window: u64,
    used: u32,
    suppressed: u64,
}

impl EventBudget {
    /// `Some(n)`: emit, mentioning `n` suppressed events; `None`: suppress this one.
    pub fn admit(&mut self, now_secs: u64, per_sec: u32) -> Option<u64> {
        if now_secs != self.window {
            self.window = now_secs;
            self.used = 0;
        }
        if self.used >= per_sec {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.used = self.used.saturating_add(1);
        Some(std::mem::take(&mut self.suppressed))
    }
}

fn suppressed_note(n: u64) -> Option<String> {
    (n > 0).then(|| format!("{n} similar events suppressed by the event budget"))
}

pub(crate) struct Shared {
    pub cfg: FakeNetConfig,
    pub env: Arc<dyn Env>,
    pub observer: Arc<dyn FakeNetObserver>,
    pub artifacts: Arc<dyn ArtifactSink>,
    pub sessions: Arc<dyn SessionDirectory>,
    pub fetch: Arc<FetchProxy>,
    pub tls: Option<Arc<SinkTls>>,
    pub dns: Arc<DnsResponder>,
    pub ntp: NtpResponder,
    conn_ids: AtomicU64,
    slots: Arc<Semaphore>,
    capacity_budget: parking_lot::Mutex<EventBudget>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

/// Per-connection state handed to the sink services.
pub(crate) struct ConnState {
    pub ctx: EventContext,
    pub counters: Counters,
    pub deadline: tokio::time::Instant,
    pub depth: u8,
}

impl ConnState {
    /// The context with the current time.
    pub fn ctx_now(&self, shared: &Shared) -> EventContext {
        let mut ctx = self.ctx.clone();
        ctx.time_unix_ms = unix_millis(shared.env.as_ref());
        ctx
    }
}

impl Shared {
    pub fn emit(&self, event: FakeNetEvent) {
        self.observer.on_event(event);
    }

    pub fn summarize(&self, bytes: &[u8], total: u64) -> PayloadSummary {
        PayloadSummary {
            size: total,
            sha256: sha256_hex(bytes),
            preview: preview(bytes, self.cfg.limits.preview_bytes),
            truncated: total > bytes.len() as u64,
        }
    }

    pub fn verdict(
        &self,
        st: &ConnState,
        protocol: Protocol,
        summary: String,
        answer: Answer,
    ) -> Verdict {
        Verdict {
            ctx: st.ctx_now(self),
            protocol,
            summary,
            answer,
            bytes_in: st.counters.inbound(),
            bytes_out: st.counters.outbound(),
            payload: None,
            mail: None,
            dns: None,
            notes: Vec::new(),
        }
    }

    pub fn anomaly(&self, st: &ConnState, protocol: Protocol, kind: AnomalyKind, detail: &str) {
        self.emit(FakeNetEvent::Anomaly {
            ctx: st.ctx_now(self),
            protocol,
            kind,
            detail: detail.to_owned(),
        });
    }

    /// Stores an artifact; returns its hash. Failures are reported as anomalies.
    pub async fn store(&self, st: &ConnState, bytes: Bytes, kind: ArtifactKind) -> String {
        let sha = sha256_hex(&bytes);
        let artifact = Artifact {
            sha256: sha.clone(),
            bytes,
            kind,
            session: st.ctx.session.clone(),
            client: st.ctx.client,
        };
        if let Err(e) = self.artifacts.store(artifact).await {
            self.anomaly(
                st,
                Protocol::Generic,
                AnomalyKind::ArtifactStoreFailed,
                &e.to_string(),
            );
        }
        sha
    }

    fn now_secs(&self) -> u64 {
        self.env.monotonic().as_secs()
    }

    fn next_id(&self) -> u64 {
        self.conn_ids.fetch_add(1, Ordering::Relaxed)
    }

    fn context(
        &self,
        transport: Transport,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> EventContext {
        self.context_via(transport, client, destination, None)
    }

    /// The context of a connection, relayed by `gateway` when it is `Some`.
    fn context_via(
        &self,
        transport: Transport,
        client: SocketAddr,
        destination: SocketAddr,
        gateway: Option<String>,
    ) -> EventContext {
        let destination_name = self.dns.names().lock().name_for(destination.ip());
        EventContext {
            time_unix_ms: unix_millis(self.env.as_ref()),
            conn_id: self.next_id(),
            transport,
            client,
            destination,
            destination_name,
            destination_port: destination.port(),
            session: self.sessions.lookup_via(client.ip(), gateway.as_deref()),
            tls: false,
            gateway,
        }
    }

    /// Captures the ClientHello, terminates TLS with the sink CA, and reports both. Returns
    /// the decrypted stream, or `None` after reporting a failed handshake.
    pub async fn terminate_tls(
        &self,
        st: &mut ConnState,
        mut io: BoxedIo,
        initial: Vec<u8>,
    ) -> Option<BoxedIo> {
        let tls = self.tls.as_ref()?;
        let limits = &self.cfg.limits;
        let (records, complete) = capture_client_hello(
            &mut io,
            initial,
            limits.max_client_hello_bytes,
            Duration::from_millis(self.cfg.tls.handshake_timeout_ms.max(1)),
        )
        .await;
        let replay = records.clone();
        let io: BoxedIo = Box::new(Prefixed::new(replay, io));
        match tls.accept(io, st.ctx.destination.ip()).await {
            Ok(accepted) => {
                if let Some(sni) = &accepted.summary.sni {
                    st.ctx.destination_name = Some(sni.clone());
                }
                st.ctx.tls = true;
                self.emit(FakeNetEvent::ClientHello {
                    ctx: st.ctx_now(self),
                    sni: accepted.summary.sni.clone(),
                    alpn: accepted.alpn_offered.clone(),
                    records,
                    incomplete: !complete,
                });
                Some(accepted.io)
            }
            Err(failure) => {
                if let Some(sni) = &failure.sni {
                    st.ctx.destination_name = Some(sni.clone());
                }
                self.emit(FakeNetEvent::ClientHello {
                    ctx: st.ctx_now(self),
                    sni: failure.sni.clone(),
                    alpn: failure.alpn_offered.clone(),
                    records,
                    incomplete: !complete,
                });
                let detail = failure.error.to_string();
                self.anomaly(st, Protocol::Tls, AnomalyKind::TlsHandshakeFailed, &detail);
                let mut v = self.verdict(
                    st,
                    Protocol::Tls,
                    format!("TLS to {}", failure.sni.as_deref().unwrap_or("(no SNI)")),
                    Answer::Recorded,
                );
                v.notes.push(detail);
                self.emit(FakeNetEvent::Verdict(v));
                None
            }
        }
    }
}

/// Entry point.
pub struct FakeNet;

impl FakeNet {
    /// Validates `config`, binds every configured socket, and starts serving.
    pub async fn start(
        config: FakeNetConfig,
        deps: FakeNetDeps,
        env: Arc<dyn Env>,
    ) -> Result<FakeNetHandle, StartError> {
        config.validate()?;
        let serves_dns = !config.listen.dns_udp.is_empty() || !config.listen.dns_tcp.is_empty();
        if serves_dns && !config.dns.has_v4_sink() {
            return Err(ConfigError::new(
                "dns.sink: at least one IPv4 sink address is required when DNS is served",
            )
            .into());
        }
        let tls = if config.tls.enabled {
            Some(Arc::new(SinkTls::new(
                config.tls.clone(),
                Arc::clone(&env),
            )?))
        } else {
            None
        };
        // The way out comes from the configuration only, never from the caller's dialer.
        let fetch = Arc::new(
            FetchProxy::new(
                config.fetch.clone(),
                Arc::clone(&deps.resolver),
                Arc::clone(&deps.dialer),
                Arc::clone(&deps.artifacts),
                Arc::clone(&deps.observer),
                Arc::clone(&env),
            )?
            .with_upstream(&config.fetch_upstream)?,
        );
        if config.fetch.enabled && config.fetch_upstream == FetchUpstream::Refuse {
            tracing::warn!(
                "the fetch policy is enabled but `fetch_upstream` is not set: every fetch is refused"
            );
        }
        let shared = Arc::new(Shared {
            dns: Arc::new(DnsResponder::new(config.dns.clone())),
            ntp: NtpResponder::new(config.ntp.clone()),
            slots: Arc::new(Semaphore::new(config.limits.max_connections)),
            cfg: config,
            env,
            observer: deps.observer,
            artifacts: deps.artifacts,
            sessions: deps.sessions,
            fetch,
            tls,
            conn_ids: AtomicU64::new(1),
            capacity_budget: parking_lot::Mutex::new(EventBudget::default()),
            cancel: CancellationToken::new(),
            tracker: TaskTracker::new(),
        });

        // Bind everything first so that a failure leaves nothing running.
        let listen = shared.cfg.listen.clone();
        let mut bound = BoundAddrs::default();
        let mut dns_udp = Vec::new();
        for addr in &listen.dns_udp {
            let s = bind_udp(*addr, "dns-udp").await?;
            bound.dns_udp.push(local(&s, *addr));
            dns_udp.push(s);
        }
        let mut dns_tcp = Vec::new();
        for addr in &listen.dns_tcp {
            let l = bind_tcp(*addr, "dns-tcp").await?;
            bound.dns_tcp.push(l.local_addr().unwrap_or(*addr));
            dns_tcp.push(l);
        }
        let mut ntp = Vec::new();
        for addr in &listen.ntp {
            let s = bind_udp(*addr, "ntp").await?;
            bound.ntp.push(local(&s, *addr));
            ntp.push(s);
        }
        let mut tcp = Vec::new();
        for spec in &listen.tcp {
            for range in &spec.ports {
                for port in range.iter() {
                    let addr = SocketAddr::new(spec.address, port);
                    let l =
                        transparent::bind(addr, spec.original_destination).map_err(|source| {
                            StartError::Bind {
                                what: "tcp",
                                addr,
                                source,
                            }
                        })?;
                    bound.tcp.push(l.local_addr().unwrap_or(addr));
                    tcp.push((l, spec.original_destination));
                }
            }
        }
        let mut gateway = Vec::new();
        for spec in &listen.gateway {
            let l = bind_tcp(spec.address, "gateway").await?;
            bound.gateway.push(l.local_addr().unwrap_or(spec.address));
            gateway.push((l, Arc::new(spec.clone())));
        }
        let mut udp = Vec::new();
        for spec in &listen.udp {
            for range in &spec.ports {
                for port in range.iter() {
                    let addr = SocketAddr::new(spec.address, port);
                    let s = bind_udp(addr, "udp").await?;
                    bound.udp.push(local(&s, addr));
                    udp.push(s);
                }
            }
        }

        for s in dns_udp {
            let sh = Arc::clone(&shared);
            shared
                .tracker
                .spawn(async move { dns_udp_loop(sh, s).await });
        }
        for l in dns_tcp {
            let sh = Arc::clone(&shared);
            shared
                .tracker
                .spawn(async move { accept_loop(sh, l, AcceptKind::Dns).await });
        }
        for (l, spec) in gateway {
            let sh = Arc::clone(&shared);
            shared
                .tracker
                .spawn(async move { accept_loop(sh, l, AcceptKind::Gateway(spec)).await });
        }
        for s in ntp {
            let sh = Arc::clone(&shared);
            shared.tracker.spawn(async move { ntp_loop(sh, s).await });
        }
        for (l, mode) in tcp {
            let sh = Arc::clone(&shared);
            shared
                .tracker
                .spawn(async move { accept_loop(sh, l, AcceptKind::CatchAll(mode)).await });
        }
        for s in udp {
            let sh = Arc::clone(&shared);
            shared
                .tracker
                .spawn(async move { udp_record_loop(sh, s).await });
        }
        tracing::info!(?bound, "fake internet started");
        Ok(FakeNetHandle { shared, bound })
    }
}

/// Control of a running instance.
pub struct FakeNetHandle {
    shared: Arc<Shared>,
    bound: BoundAddrs,
}

impl std::fmt::Debug for FakeNetHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeNetHandle")
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl Drop for FakeNetHandle {
    /// Dropping the handle stops the listeners (without waiting); use
    /// [`FakeNetHandle::shutdown`] to wait for open connections.
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

impl FakeNetHandle {
    /// The bound addresses.
    pub fn bound(&self) -> &BoundAddrs {
        &self.bound
    }

    /// The sink CA certificate (PEM) to install in twin trust stores, if TLS is enabled.
    pub fn ca_cert_pem(&self) -> Option<String> {
        self.shared
            .tls
            .as_ref()
            .map(|t| t.ca().cert_pem().to_owned())
    }

    /// The sink TLS terminator, usable as an `rsh_base::TlsUpgrader`.
    pub fn tls(&self) -> Option<Arc<SinkTls>> {
        self.shared.tls.clone()
    }

    /// The fetch proxy.
    pub fn fetch_proxy(&self) -> Arc<FetchProxy> {
        Arc::clone(&self.shared.fetch)
    }

    /// Replaces the fetch policy at run time (for example to grant or revoke a session).
    pub fn set_fetch_policy(&self, policy: FetchPolicy) -> Result<(), ConfigError> {
        self.shared.fetch.set_policy(policy)
    }

    /// The name the DNS sinkhole handed `ip` out for (per-name addressing only).
    pub fn name_for_address(&self, ip: IpAddr) -> Option<String> {
        self.shared.dns.names().lock().name_for(ip)
    }

    /// Serves a TCP connection accepted elsewhere (for example a twin relay that redirected
    /// it), as if it had arrived on `destination`.
    pub async fn serve_tcp(&self, io: BoxedIo, client: SocketAddr, destination: SocketAddr) {
        serve_catch_all(Arc::clone(&self.shared), io, client, destination, None).await;
    }

    /// Like [`serve_tcp`](Self::serve_tcp) for a connection relayed by the twin gateway
    /// named `gateway` (attributed through [`SessionDirectory::lookup_via`]).
    pub async fn serve_tcp_via(
        &self,
        io: BoxedIo,
        client: SocketAddr,
        destination: SocketAddr,
        gateway: &str,
    ) {
        serve_catch_all(
            Arc::clone(&self.shared),
            io,
            client,
            destination,
            Some(gateway.to_owned()),
        )
        .await;
    }

    /// Stops accepting, asks open connections to finish, and waits up to the configured grace
    /// period.
    pub async fn shutdown(self) -> ShutdownReport {
        self.shared.cancel.cancel();
        self.shared.tracker.close();
        let grace = Duration::from_millis(self.shared.cfg.limits.shutdown_grace_ms);
        let forced = tokio::time::timeout(grace, self.shared.tracker.wait())
            .await
            .is_err();
        tracing::info!(forced, "fake internet stopped");
        ShutdownReport { forced }
    }
}

async fn bind_tcp(addr: SocketAddr, what: &'static str) -> Result<TcpListener, StartError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| StartError::Bind { what, addr, source })
}

async fn bind_udp(addr: SocketAddr, what: &'static str) -> Result<UdpSocket, StartError> {
    UdpSocket::bind(addr)
        .await
        .map_err(|source| StartError::Bind { what, addr, source })
}

fn local(s: &UdpSocket, fallback: SocketAddr) -> SocketAddr {
    s.local_addr().unwrap_or(fallback)
}

#[derive(Clone)]
enum AcceptKind {
    Dns,
    CatchAll(OriginalDestination),
    Gateway(Arc<GatewayListen>),
}

async fn accept_loop(shared: Arc<Shared>, listener: TcpListener, kind: AcceptKind) {
    loop {
        let accepted = tokio::select! {
            () = shared.cancel.cancelled() => return,
            r = listener.accept() => r,
        };
        let (stream, client) = match accepted {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let local = stream
            .local_addr()
            .unwrap_or_else(|_| listener.local_addr().unwrap_or(client));
        let sh = Arc::clone(&shared);
        let kind = kind.clone();
        shared.tracker.spawn(async move {
            match kind {
                AcceptKind::Dns => dns_tcp_conn(sh, stream, client, local).await,
                AcceptKind::CatchAll(mode) => {
                    let destination = transparent::destination(&stream, mode, local);
                    let _ = stream.set_nodelay(true);
                    serve_catch_all(sh, Box::new(stream), client, destination, None).await;
                }
                AcceptKind::Gateway(spec) => {
                    let _ = stream.set_nodelay(true);
                    gateway_conn(sh, stream, client, local, &spec).await;
                }
            }
        });
    }
}

async fn serve_catch_all(
    shared: Arc<Shared>,
    io: BoxedIo,
    client: SocketAddr,
    destination: SocketAddr,
    gateway: Option<String>,
) {
    let Ok(permit) = Arc::clone(&shared.slots).try_acquire_owned() else {
        let ctx = shared.context_via(Transport::Tcp, client, destination, gateway);
        capacity_refusal(&shared, ctx);
        return;
    };
    serve_permitted(shared, permit, io, client, destination, gateway).await;
}

/// Reports a connection dropped for lack of a connection slot (within the event budget).
fn capacity_refusal(shared: &Shared, ctx: EventContext) {
    let admitted = shared
        .capacity_budget
        .lock()
        .admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec);
    let Some(suppressed) = admitted else {
        return;
    };
    let port = ctx.destination_port;
    let st = ConnState {
        ctx,
        counters: Counters::default(),
        deadline: tokio::time::Instant::now(),
        depth: 0,
    };
    shared.anomaly(
        &st,
        Protocol::Generic,
        AnomalyKind::Capacity,
        "connection limit reached",
    );
    let mut v = shared.verdict(
        &st,
        Protocol::Generic,
        format!("connection to port {port} dropped"),
        Answer::Refused {
            reason: "connection limit reached".into(),
        },
    );
    v.notes.extend(suppressed_note(suppressed));
    shared.emit(FakeNetEvent::Verdict(v));
}

/// A connection relayed by a twin gateway: checks the peer, reads the PROXY header within
/// its limits (holding a connection slot), then serves the rest of the stream as a
/// catch-all connection from the header's source to its destination.
async fn gateway_conn(
    shared: Arc<Shared>,
    mut stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    spec: &GatewayListen,
) {
    if !spec.trusts(peer.ip()) {
        let ctx = shared.context(Transport::Tcp, peer, local);
        refused_gateway(&shared, ctx, "connection from an untrusted gateway peer");
        return;
    }
    let Ok(permit) = Arc::clone(&shared.slots).try_acquire_owned() else {
        let ctx = shared.context(Transport::Tcp, peer, local);
        capacity_refusal(&shared, ctx);
        return;
    };
    let header = tokio::select! {
        () = shared.cancel.cancelled() => return,
        r = proxy::read_header(
            &mut stream,
            spec.max_header_bytes,
            Duration::from_millis(spec.header_timeout_ms),
        ) => r,
    };
    let (header, rest) = match header {
        Ok(h) => h,
        Err(e) => {
            let ctx = shared.context(Transport::Tcp, peer, local);
            refused_gateway(&shared, ctx, &e.to_string());
            return;
        }
    };
    if header.command == ProxyCommand::Local {
        // The gateway's own health check: nothing relayed.
        return;
    }
    let gateway = header.unique_id();
    let (Some(client), Some(destination)) = (header.source, header.destination) else {
        let ctx = shared.context_via(Transport::Tcp, peer, local, gateway);
        refused_gateway(&shared, ctx, "PROXY header without addresses");
        return;
    };
    if header.transport != Some(Transport::Tcp) {
        let ctx = shared.context_via(Transport::Tcp, client, destination, gateway);
        refused_gateway(&shared, ctx, "only relayed TCP streams are served");
        return;
    }
    let io: BoxedIo = Box::new(Prefixed::new(rest, stream));
    if spec.datagrams {
        datagram_tunnel(shared, permit, io, client, destination, gateway).await;
    } else {
        serve_permitted(shared, permit, io, client, destination, gateway).await;
    }
}

/// The twin's relayed UDP datagrams. Port 53 is answered as DNS, port 123 as NTP, everything
/// else is recorded and not answered. The stream ends on anything that is not the framing, on
/// an idle or lifetime limit, and on shutdown; the relay then reconnects.
async fn datagram_tunnel(
    shared: Arc<Shared>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    mut io: BoxedIo,
    peer: SocketAddr,
    relay: SocketAddr,
    gateway: Option<String>,
) {
    let limits = &shared.cfg.limits;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(limits.max_connection_ms);
    let idle = Duration::from_millis(limits.idle_timeout_ms);
    let max = limits.max_udp_datagram;
    let cancel = shared.cancel.clone();
    let mut budget = EventBudget::default();
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let mut greeted = false;
    let broken = 'tunnel: loop {
        if !greeted && !buf.is_empty() {
            let seen = buf.len().min(datagram::MAGIC.len());
            if buf.get(..seen) != datagram::MAGIC.get(..seen) {
                break Some("not a relayed datagram stream");
            }
            if seen == datagram::MAGIC.len() {
                buf.drain(..seen);
                greeted = true;
            }
        }
        if greeted {
            loop {
                let (datagram, consumed) = match datagram::parse(&buf, max) {
                    datagram::FrameParse::Complete { datagram, consumed } => (datagram, consumed),
                    datagram::FrameParse::NeedMore => break,
                    datagram::FrameParse::Invalid(why) => break 'tunnel Some(why),
                };
                buf.drain(..consumed.min(buf.len()));
                let client = SocketAddr::new(peer.ip(), datagram.port);
                let reply = relayed_datagram(&shared, client, &datagram, &gateway, &mut budget);
                if let Some(frame) =
                    reply.and_then(|r| datagram::encode(datagram.port, datagram.remote, &r))
                {
                    let write = async {
                        io.write_all(&frame).await?;
                        io.flush().await
                    };
                    let written = tokio::select! {
                        () = cancel.cancelled() => break 'tunnel None,
                        r = tokio::time::timeout_at(deadline, write) => r,
                    };
                    if !matches!(written, Ok(Ok(()))) {
                        break 'tunnel None;
                    }
                }
            }
        }
        let until = deadline.min(tokio::time::Instant::now() + idle);
        let read = tokio::select! {
            () = cancel.cancelled() => break None,
            r = tokio::time::timeout_at(until, io.read(&mut chunk)) => r,
        };
        match read {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            _ => break None,
        }
    };
    if let Some(why) = broken {
        let ctx = shared.context_via(Transport::Tcp, peer, relay, gateway);
        refused_gateway(&shared, ctx, why);
    }
}

/// One relayed datagram: reported (within the event budget) and, for DNS and NTP, answered.
fn relayed_datagram(
    shared: &Shared,
    client: SocketAddr,
    datagram: &datagram::Datagram,
    gateway: &Option<String>,
    budget: &mut EventBudget,
) -> Option<Vec<u8>> {
    let context = || shared.context_via(Transport::Udp, client, datagram.remote, gateway.clone());
    let data = datagram.payload.as_slice();
    let admit = |budget: &mut EventBudget| {
        budget.admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec)
    };
    match datagram.remote.port() {
        53 => {
            let mut out = shared.dns.respond(data, Transport::Udp);
            let reply = out.response.take();
            let sent = reply.as_ref().map_or(0, |r| r.len() as u64);
            if let Some(suppressed) = admit(budget) {
                out.notes.extend(suppressed_note(suppressed));
                emit_dns_ctx(shared, context(), data, out, sent);
            }
            reply
        }
        123 => {
            let out = shared.ntp.handle(data, shared.env.now());
            let reply = out.reply.clone();
            let sent = reply.as_ref().map_or(0, |r| r.len() as u64);
            if let Some(suppressed) = admit(budget) {
                emit_ntp(shared, context(), data, out, sent, suppressed);
            }
            reply
        }
        _ => {
            if let Some(suppressed) = admit(budget) {
                emit_udp(shared, context(), data, suppressed);
            }
            None
        }
    }
}

fn refused_gateway(shared: &Shared, ctx: EventContext, why: &str) {
    let admitted = shared
        .capacity_budget
        .lock()
        .admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec);
    if admitted.is_none() {
        return;
    }
    let st = ConnState {
        ctx,
        counters: Counters::default(),
        deadline: tokio::time::Instant::now(),
        depth: 0,
    };
    shared.anomaly(&st, Protocol::Generic, AnomalyKind::Malformed, why);
    let v = shared.verdict(
        &st,
        Protocol::Generic,
        "gateway connection refused".to_owned(),
        Answer::Refused {
            reason: why.to_owned(),
        },
    );
    shared.emit(FakeNetEvent::Verdict(v));
}

async fn serve_permitted(
    shared: Arc<Shared>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    io: BoxedIo,
    client: SocketAddr,
    destination: SocketAddr,
    gateway: Option<String>,
) {
    let ctx = shared.context_via(Transport::Tcp, client, destination, gateway);
    let counters = Counters::default();
    let limits = &shared.cfg.limits;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(limits.max_connection_ms);
    let mut st = ConnState {
        ctx,
        counters: counters.clone(),
        deadline,
        depth: 0,
    };
    let io: BoxedIo = Box::new(Counted::new(io, counters));
    let cancel = shared.cancel.clone();
    let finished = tokio::select! {
        () = cancel.cancelled() => false,
        r = tokio::time::timeout_at(deadline, dispatch(&shared, &mut st, io)) => r.is_ok(),
    };
    if !finished {
        let mut v = shared.verdict(
            &st,
            Protocol::Generic,
            format!("connection to port {} cut", st.ctx.destination_port),
            Answer::Recorded,
        );
        v.notes.push(if shared.cancel.is_cancelled() {
            "shutdown".into()
        } else {
            "connection lifetime limit reached".into()
        });
        shared.emit(FakeNetEvent::Verdict(v));
    }
}

/// Sniffs and hands the stream to the right sink service. Recursive for TLS and tunnels.
fn dispatch<'a>(shared: &'a Shared, st: &'a mut ConnState, mut io: BoxedIo) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let behaviour = shared
            .cfg
            .tcp
            .behaviour_for(st.ctx.destination_port)
            .clone();
        if behaviour.dns {
            return serve_dns_port(shared, st, io).await;
        }
        if let Some(profile) = &behaviour.lines {
            return serve_lines_port(shared, st, io, profile).await;
        }
        let label = behaviour.label.clone();
        let banner = behaviour.banner.as_ref().map(|b| b.bytes());
        let idle_service =
            |shared: &'a Shared, st: &'a mut ConnState, io: BoxedIo, initial: Vec<u8>| {
                let label = label.clone();
                let banner = banner.clone();
                async move {
                    match behaviour.idle {
                        IdleService::Smtp => {
                            smtp::serve(shared, st, Box::new(Prefixed::new(initial, io))).await
                        }
                        IdleService::Generic => {
                            generic::serve(
                                shared,
                                st,
                                io,
                                initial,
                                Protocol::Generic,
                                banner,
                                label.as_deref(),
                            )
                            .await
                        }
                    }
                }
            };
        if behaviour.server_first {
            return idle_service(shared, st, io, Vec::new()).await;
        }
        let sniffed = match read_and_sniff(
            &mut io,
            shared.cfg.tcp.sniff_max_bytes,
            Duration::from_millis(shared.cfg.tcp.sniff_timeout_ms),
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return,
        };
        let initial = sniffed.bytes;
        match sniffed.kind {
            None if sniffed.eof => {
                let v = shared.verdict(
                    st,
                    Protocol::Generic,
                    format!("empty connection to port {}", st.ctx.destination_port),
                    Answer::Recorded,
                );
                shared.emit(FakeNetEvent::Verdict(v));
            }
            None => idle_service(shared, st, io, initial).await,
            Some(Sniffed::Tls) if shared.tls.is_some() && !st.ctx.tls => {
                if let Some(inner) = shared.terminate_tls(st, io, initial).await {
                    dispatch_inner(shared, st, inner).await;
                }
            }
            Some(Sniffed::Http) => {
                let replay: BoxedIo = Box::new(Prefixed::new(initial, io));
                if let HttpExit::Tunnel { host, port, io } = http::serve(shared, st, replay).await {
                    if st.depth >= shared.cfg.limits.max_dispatch_depth {
                        shared.anomaly(
                            st,
                            Protocol::Http,
                            AnomalyKind::LimitExceeded,
                            "tunnel nesting too deep",
                        );
                        return;
                    }
                    st.depth = st.depth.saturating_add(1);
                    st.ctx.destination_name = Some(host);
                    st.ctx.destination_port = port;
                    dispatch(shared, st, io).await;
                }
            }
            Some(Sniffed::Smtp) => {
                smtp::serve(shared, st, Box::new(Prefixed::new(initial, io))).await;
            }
            Some(kind) => {
                let protocol = match kind {
                    Sniffed::Irc => Protocol::Irc,
                    Sniffed::Ssh => Protocol::Ssh,
                    Sniffed::Tls => Protocol::Tls,
                    _ => Protocol::Generic,
                };
                let banner = behaviour.banner.as_ref().map(|b| b.bytes());
                generic::serve(
                    shared,
                    st,
                    io,
                    initial,
                    protocol,
                    banner,
                    behaviour.label.as_deref(),
                )
                .await;
            }
        }
    })
}

/// Dispatch inside TLS: no second TLS layer.
fn dispatch_inner<'a>(shared: &'a Shared, st: &'a mut ConnState, io: BoxedIo) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        if st.depth >= shared.cfg.limits.max_dispatch_depth {
            shared.anomaly(
                st,
                Protocol::Tls,
                AnomalyKind::LimitExceeded,
                "dispatch nesting too deep",
            );
            return;
        }
        st.depth = st.depth.saturating_add(1);
        dispatch(shared, st, io).await;
    })
}

async fn dns_udp_loop(shared: Arc<Shared>, socket: UdpSocket) {
    let mut buf = vec![0u8; shared.cfg.limits.max_udp_datagram];
    let destination = socket.local_addr().ok();
    let mut budget = EventBudget::default();
    loop {
        let received = tokio::select! {
            () = shared.cancel.cancelled() => return,
            r = socket.recv_from(&mut buf) => r,
        };
        let Ok((n, client)) = received else { continue };
        let query = buf.get(..n).unwrap_or_default();
        let dest = destination.unwrap_or(client);
        let mut out = shared.dns.respond(query, Transport::Udp);
        let mut sent = 0u64;
        if let Some(resp) = &out.response
            && socket.send_to(resp, client).await.is_ok()
        {
            sent = resp.len() as u64;
        }
        let Some(suppressed) =
            budget.admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec)
        else {
            continue;
        };
        out.notes.extend(suppressed_note(suppressed));
        emit_dns(&shared, Transport::Udp, client, dest, query, out, sent);
    }
}

fn emit_dns(
    shared: &Shared,
    transport: Transport,
    client: SocketAddr,
    destination: SocketAddr,
    query: &[u8],
    out: crate::dns::DnsOutcome,
    sent: u64,
) {
    let ctx = shared.context(transport, client, destination);
    emit_dns_ctx(shared, ctx, query, out, sent);
}

/// Reports one DNS exchange with an existing context.
pub(crate) fn emit_dns_ctx(
    shared: &Shared,
    mut ctx: EventContext,
    query: &[u8],
    out: crate::dns::DnsOutcome,
    sent: u64,
) {
    if !out.detail.qname.is_empty() {
        ctx.destination_name = Some(out.detail.qname.clone());
    }
    let summary = if out.detail.qname.is_empty() {
        "malformed DNS message".to_owned()
    } else {
        format!("{} {}", out.detail.qtype_name, out.detail.qname)
    };
    let verdict = Verdict {
        ctx,
        protocol: Protocol::Dns,
        summary,
        answer: out.answer,
        bytes_in: query.len() as u64,
        bytes_out: sent,
        payload: None,
        mail: None,
        dns: Some(out.detail),
        notes: out.notes,
    };
    shared.emit(FakeNetEvent::Verdict(verdict));
}

/// A catch-all port configured with `dns: true`: DNS over TCP, or DNS over TLS when the client
/// opens with a ClientHello and the sink CA is enabled.
async fn serve_dns_port(shared: &Shared, st: &mut ConnState, mut io: BoxedIo) {
    let sniffed = match read_and_sniff(
        &mut io,
        shared.cfg.tcp.sniff_max_bytes,
        Duration::from_millis(shared.cfg.tcp.sniff_timeout_ms),
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return,
    };
    let initial = sniffed.bytes;
    if sniffed.kind == Some(Sniffed::Tls) && shared.tls.is_some() && !st.ctx.tls {
        if let Some(inner) = shared.terminate_tls(st, io, initial).await {
            dispatch_inner(shared, st, inner).await;
        }
        return;
    }
    let mut io: BoxedIo = Box::new(Prefixed::new(initial, io));
    let answered = dns_stream(shared, st, &mut io).await;
    if answered == 0 {
        let mut v = shared.verdict(
            st,
            Protocol::Dns,
            format!(
                "DNS stream to port {} without a query",
                st.ctx.destination_port
            ),
            Answer::Recorded,
        );
        v.notes.push("no complete DNS message".into());
        shared.emit(FakeNetEvent::Verdict(v));
    }
    let _ = io.shutdown().await;
}

/// A catch-all port with a line-protocol profile. A greeting-first profile starts at once; one
/// that waits for the client sniffs first and terminates TLS when the sink CA is enabled.
async fn serve_lines_port(
    shared: &Shared,
    st: &mut ConnState,
    mut io: BoxedIo,
    profile: &crate::lines::LineProfile,
) {
    if !profile.greet_after_first_line {
        return crate::lines::serve(shared, st, io, Vec::new(), profile).await;
    }
    let sniffed = match read_and_sniff(
        &mut io,
        shared.cfg.tcp.sniff_max_bytes,
        Duration::from_millis(shared.cfg.tcp.sniff_timeout_ms),
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return,
    };
    let initial = sniffed.bytes;
    if sniffed.kind == Some(Sniffed::Tls) && shared.tls.is_some() && !st.ctx.tls {
        if let Some(inner) = shared.terminate_tls(st, io, initial).await {
            dispatch_inner(shared, st, inner).await;
        }
        return;
    }
    crate::lines::serve(shared, st, io, initial, profile).await;
}

/// Answers length-prefixed DNS messages (RFC 7766) on `io` until the client stops, a limit is
/// reached, or a message is malformed at the framing level. Returns the messages answered.
pub(crate) async fn dns_stream(shared: &Shared, st: &ConnState, io: &mut BoxedIo) -> u32 {
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    let mut answered = 0u32;
    for _ in 0..shared.cfg.limits.dns_tcp_max_queries {
        let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
        let mut len = [0u8; 2];
        let read = tokio::select! {
            () = shared.cancel.cancelled() => return answered,
            r = tokio::time::timeout_at(deadline, io.read_exact(&mut len)) => r,
        };
        if !matches!(read, Ok(Ok(_))) {
            return answered;
        }
        let n = usize::from(u16::from_be_bytes(len));
        let mut msg = vec![0u8; n];
        let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
        if !matches!(
            tokio::time::timeout_at(deadline, io.read_exact(&mut msg)).await,
            Ok(Ok(_))
        ) {
            return answered;
        }
        let out = shared.dns.respond(&msg, Transport::Tcp);
        let mut sent = 0u64;
        let mut ok = true;
        if let Some(resp) = &out.response {
            let Ok(rlen) = u16::try_from(resp.len()) else {
                return answered;
            };
            let mut framed = rlen.to_be_bytes().to_vec();
            framed.extend_from_slice(resp);
            if io.write_all(&framed).await.is_ok() && io.flush().await.is_ok() {
                sent = framed.len() as u64;
            } else {
                ok = false;
            }
        }
        let mut ctx = st.ctx_now(shared);
        ctx.transport = Transport::Tcp;
        emit_dns_ctx(shared, ctx, &msg, out, sent);
        answered = answered.saturating_add(1);
        if !ok {
            return answered;
        }
    }
    answered
}

async fn dns_tcp_conn(
    shared: Arc<Shared>,
    mut stream: TcpStream,
    client: SocketAddr,
    destination: SocketAddr,
) {
    let Ok(_permit) = Arc::clone(&shared.slots).try_acquire_owned() else {
        return;
    };
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    for _ in 0..shared.cfg.limits.dns_tcp_max_queries {
        let mut len = [0u8; 2];
        let read = tokio::select! {
            () = shared.cancel.cancelled() => return,
            r = tokio::time::timeout(idle, stream.read_exact(&mut len)) => r,
        };
        if !matches!(read, Ok(Ok(_))) {
            return;
        }
        let n = usize::from(u16::from_be_bytes(len));
        let mut msg = vec![0u8; n];
        if !matches!(
            tokio::time::timeout(idle, stream.read_exact(&mut msg)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        let out = shared.dns.respond(&msg, Transport::Tcp);
        let mut sent = 0u64;
        if let Some(resp) = &out.response {
            let Ok(rlen) = u16::try_from(resp.len()) else {
                return;
            };
            let mut framed = rlen.to_be_bytes().to_vec();
            framed.extend_from_slice(resp);
            if stream.write_all(&framed).await.is_err() {
                emit_dns(&shared, Transport::Tcp, client, destination, &msg, out, 0);
                return;
            }
            sent = framed.len() as u64;
        }
        emit_dns(
            &shared,
            Transport::Tcp,
            client,
            destination,
            &msg,
            out,
            sent,
        );
    }
}

async fn ntp_loop(shared: Arc<Shared>, socket: UdpSocket) {
    let mut buf = vec![0u8; shared.cfg.limits.max_udp_datagram];
    let destination = socket.local_addr().ok();
    let mut budget = EventBudget::default();
    loop {
        let received = tokio::select! {
            () = shared.cancel.cancelled() => return,
            r = socket.recv_from(&mut buf) => r,
        };
        let Ok((n, client)) = received else { continue };
        let request = buf.get(..n).unwrap_or_default();
        let out = shared.ntp.handle(request, shared.env.now());
        let mut sent = 0u64;
        if let Some(reply) = &out.reply
            && socket.send_to(reply, client).await.is_ok()
        {
            sent = reply.len() as u64;
        }
        let Some(suppressed) =
            budget.admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec)
        else {
            continue;
        };
        let ctx = shared.context(Transport::Udp, client, destination.unwrap_or(client));
        emit_ntp(&shared, ctx, request, out, sent, suppressed);
    }
}

fn emit_ntp(
    shared: &Shared,
    ctx: EventContext,
    request: &[u8],
    out: crate::ntp::NtpOutcome,
    sent: u64,
    suppressed: u64,
) {
    if out.reflection_probe {
        shared.emit(FakeNetEvent::Anomaly {
            ctx: ctx.clone(),
            protocol: Protocol::Ntp,
            kind: AnomalyKind::ReflectionProbe,
            detail: out.note.clone().unwrap_or_default(),
        });
    }
    let answer = if out.reply.is_some() {
        Answer::Sinkholed
    } else {
        Answer::Refused {
            reason: out.note.clone().unwrap_or_default(),
        }
    };
    let verdict = Verdict {
        ctx,
        protocol: Protocol::Ntp,
        summary: format!("NTP v{} mode {}", out.version, out.mode),
        answer,
        bytes_in: request.len() as u64,
        bytes_out: sent,
        payload: Some(shared.summarize(request, request.len() as u64)),
        mail: None,
        dns: None,
        notes: out
            .note
            .into_iter()
            .chain(suppressed_note(suppressed))
            .collect(),
    };
    shared.emit(FakeNetEvent::Verdict(verdict));
}

async fn udp_record_loop(shared: Arc<Shared>, socket: UdpSocket) {
    let mut buf = vec![0u8; shared.cfg.limits.max_udp_datagram];
    let destination = socket.local_addr().ok();
    let mut budget = EventBudget::default();
    loop {
        let received = tokio::select! {
            () = shared.cancel.cancelled() => return,
            r = socket.recv_from(&mut buf) => r,
        };
        let Ok((n, client)) = received else { continue };
        let data = buf.get(..n).unwrap_or_default();
        let Some(suppressed) =
            budget.admit(shared.now_secs(), shared.cfg.limits.max_udp_events_per_sec)
        else {
            continue;
        };
        let ctx = shared.context(Transport::Udp, client, destination.unwrap_or(client));
        emit_udp(&shared, ctx, data, suppressed);
    }
}

/// A datagram that is recorded and not answered.
fn emit_udp(shared: &Shared, ctx: EventContext, data: &[u8], suppressed: u64) {
    let verdict = Verdict {
        summary: format!("UDP {} bytes to port {}", data.len(), ctx.destination_port),
        ctx,
        protocol: Protocol::Udp,
        answer: Answer::Recorded,
        bytes_in: data.len() as u64,
        bytes_out: 0,
        payload: Some(shared.summarize(data, data.len() as u64)),
        mail: None,
        dns: None,
        notes: suppressed_note(suppressed).into_iter().collect(),
    };
    shared.emit(FakeNetEvent::Verdict(verdict));
}

#[cfg(test)]
mod tests {
    use super::EventBudget;

    #[test]
    fn event_budget_admits_per_second_and_reports_suppressed() {
        let mut b = EventBudget::default();
        assert_eq!(b.admit(10, 2), Some(0));
        assert_eq!(b.admit(10, 2), Some(0));
        assert_eq!(b.admit(10, 2), None);
        assert_eq!(b.admit(10, 2), None);
        // A new window admits again and reports the two suppressed events once.
        assert_eq!(b.admit(11, 2), Some(2));
        assert_eq!(b.admit(11, 2), Some(0));
        assert_eq!(b.admit(11, 2), None);
        // A zero budget suppresses everything.
        let mut z = EventBudget::default();
        assert_eq!(z.admit(1, 0), None);
    }
}
