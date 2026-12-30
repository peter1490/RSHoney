//! The session pipeline every connection and datagram goes through.
//!
//! 1. identifiers (rsh-core session id) and the connection's identity (`local` is the
//!    logical decoy address), registered with the [kill switches](crate::safety): a session
//!    one covers is not served, and one engaged later cancels it;
//! 2. byte counting and recording (the recorder wraps the stream; the service never sees
//!    the raw socket);
//! 3. a `connection open` event, then the service, in its own task so that a panic stays
//!    inside the session, bounded by `limits.max_session_ms` and cancelled by drain, decoy
//!    removal or kill switch (a service that does not stop within the grace is aborted);
//! 4. the recording is finished (manifest sealed and stored) and a `connection close`
//!    summary event is emitted with the close reason, byte counts, duration and the manifest
//!    reference, also for sessions that sent nothing, panicked or timed out.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use rsh_base::{BoxedIo, ConnInfo, Env, Transport};
use rsh_core::event::{
    Capture, ConnectionDetail, ConnectionEvent, ConnectionPhase, Event, Payload,
};
use rsh_core::ids::SessionId;
use rsh_core::ports::EventSink;
use rsh_recorder::{Direction, Recorder, SessionRecorder};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::budget::SessionPermit;
use crate::config::{ActorKey, LimitsConfig};
use crate::datagram::{
    AggSession, DatagramTelemetry, GuardRefusal, PeerGuard, Placement, TelemetryStats,
};
use crate::decoy::BuiltDecoy;
use crate::events::{DecoyStamp, Emitter};
use crate::frontend::{Accepted, Datagram, DatagramReply};
use crate::metrics::{DecoyCounter, Metrics};
use crate::outbound::{Outbound, SessionIdentity};
use crate::safety::{LiveSession, Safety};
use crate::services::{DatagramIn, DatagramOut, ServiceInstance, SessionCtx, SessionEnd};

/// How long a service may take to stop after its session is cancelled.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// Longest wait for the recorder to seal a session.
const FINISH_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `task` to its end, stopping it after `max` or when `cancel` is cancelled: it has
/// [`STOP_GRACE`] to end by itself, then it is aborted. Returns how it ended, whether it
/// panicked and whether it ran too long.
async fn bounded(
    mut task: JoinHandle<SessionEnd>,
    max: Duration,
    cancel: &CancellationToken,
) -> (SessionEnd, bool, bool) {
    let finished = |r: Result<SessionEnd, tokio::task::JoinError>| match r {
        Ok(end) => (end, false, false),
        Err(e) => (
            SessionEnd::reason(if e.is_panic() { "panic" } else { "aborted" }),
            e.is_panic(),
            false,
        ),
    };
    let too_long = tokio::select! {
        biased;
        r = &mut task => return finished(r),
        () = cancel.cancelled() => false,
        () = tokio::time::sleep(max) => true,
    };
    cancel.cancel();
    let (end, panicked) = match tokio::time::timeout(STOP_GRACE, &mut task).await {
        Ok(r) => {
            let (end, panicked, _) = finished(r);
            (end, panicked)
        }
        Err(_) => {
            task.abort();
            let _ = task.await;
            (SessionEnd::reason("cancelled"), false)
        }
    };
    if too_long {
        (SessionEnd::reason("max_duration"), panicked, true)
    } else {
        (end, panicked, false)
    }
}

/// Byte counts of a stream.
#[derive(Debug, Default)]
pub struct ByteCounters {
    /// Bytes read from the client.
    pub read: AtomicU64,
    /// Bytes written to the client.
    pub written: AtomicU64,
}

/// Counts bytes in both directions.
pub struct CountingIo {
    inner: BoxedIo,
    counters: Arc<ByteCounters>,
}

impl CountingIo {
    /// Wraps `inner`.
    pub fn new(inner: BoxedIo, counters: Arc<ByteCounters>) -> Self {
        Self { inner, counters }
    }
}

fn add(c: &AtomicU64, n: usize) {
    c.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

impl AsyncRead for CountingIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            add(
                &self.counters.read,
                buf.filled().len().saturating_sub(before),
            );
        }
        r
    }
}

impl AsyncWrite for CountingIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            add(&self.counters.written, *n);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &r {
            add(&self.counters.written, *n);
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The actor key of a source.
pub fn actor_for(key: ActorKey, ip: IpAddr) -> Option<String> {
    match key {
        ActorKey::None => None,
        ActorKey::SourceAddress => Some(ip.to_string()),
        ActorKey::SourcePrefix => Some(match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        }),
    }
}

/// Puts the recording on the last event of a session: the digest of its manifest, and that
/// this node marks the bytes it offers to the store again. Retention deletes no recorded
/// object while the last event of a recent recording lacks the mark.
pub(crate) fn recorded(event: &mut Event, manifest_sha256: &str) {
    let extra = &mut event
        .rshoney
        .capture
        .get_or_insert_with(Capture::default)
        .extra;
    extra.insert(
        "manifest_sha256".into(),
        serde_json::Value::String(manifest_sha256.to_owned()),
    );
    extra.insert("marks_reoffers".into(), serde_json::Value::Bool(true));
}

/// How a session ended, for callers and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOutcome {
    /// Session id.
    pub session_id: String,
    /// Close reason written to the summary event.
    pub close_reason: String,
    /// Whether the service panicked.
    pub panicked: bool,
    /// SHA-256 of the sealed manifest, when the recording finished.
    pub manifest_sha256: Option<String>,
}

/// The pipeline's node-wide parts.
pub struct Pipeline {
    node: String,
    sink: Arc<dyn EventSink>,
    recorder: Arc<Recorder>,
    env: Arc<dyn Env>,
    metrics: Arc<Metrics>,
    limits: LimitsConfig,
    actor_key: ActorKey,
    guard: PeerGuard,
    telemetry: DatagramTelemetry,
    data: std::sync::OnceLock<Arc<crate::frontend::data::DataListenerHub>>,
    safety: std::sync::OnceLock<Arc<Safety>>,
    outbound: std::sync::OnceLock<Arc<Outbound>>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl Pipeline {
    /// The pipeline.
    pub fn new(
        node: impl Into<String>,
        sink: Arc<dyn EventSink>,
        recorder: Arc<Recorder>,
        env: Arc<dyn Env>,
        metrics: Arc<Metrics>,
        limits: LimitsConfig,
        actor_key: ActorKey,
    ) -> Self {
        let guard = PeerGuard::new(&limits.datagram);
        let telemetry = DatagramTelemetry::new(limits.datagram.events.clone(), env.monotonic());
        Self {
            node: node.into(),
            sink,
            recorder,
            env,
            metrics,
            limits,
            actor_key,
            guard,
            telemetry,
            data: std::sync::OnceLock::new(),
            safety: std::sync::OnceLock::new(),
            outbound: std::sync::OnceLock::new(),
        }
    }

    /// Registers every session with `safety` (set once, at node start).
    pub fn set_safety(&self, safety: Arc<Safety>) {
        let _ = self.safety.set(safety);
    }

    /// Tells `outbound` who each stream session is, so that the traffic of its twin is named
    /// for it (set once, at node start).
    pub fn set_outbound(&self, outbound: Arc<Outbound>) {
        let _ = self.outbound.set(outbound);
    }

    /// Registers a session with the kill switches; `Err` when one keeps it from being served.
    fn admit(
        &self,
        session: &str,
        decoy: &BuiltDecoy,
        local: IpAddr,
        token: &CancellationToken,
    ) -> Result<Option<LiveSession>, ()> {
        let Some(safety) = self.safety.get() else {
            return Ok(None);
        };
        safety
            .register(session, &decoy.id, local, token)
            .map(Some)
            .map_err(|reason| {
                Metrics::inc(&self.metrics.refused_killed);
                self.metrics.decoy(&decoy.id, DecoyCounter::Refused);
                tracing::debug!(decoy = %decoy.id, %reason, "session not served");
            })
    }

    /// Gives stream sessions data listeners from `hub` (set once, at node start).
    pub fn set_data_listeners(&self, hub: Arc<crate::frontend::data::DataListenerHub>) {
        let _ = self.data.set(hub);
    }

    /// The recorder.
    pub fn recorder(&self) -> &Arc<Recorder> {
        &self.recorder
    }

    /// The event sink.
    pub fn sink(&self) -> &Arc<dyn EventSink> {
        &self.sink
    }

    /// The reflection and amplification guard of the datagram path.
    pub fn guard(&self) -> &PeerGuard {
        &self.guard
    }

    /// Sizes of the datagram aggregation state.
    pub fn datagram_telemetry(&self) -> TelemetryStats {
        self.telemetry.stats()
    }

    /// The connection and emitter of a session on route `route_index` of `decoy`.
    fn parts(
        &self,
        decoy: &BuiltDecoy,
        route_index: usize,
        peer: std::net::SocketAddr,
        transport: Transport,
        session_id: Option<String>,
    ) -> Option<(ConnInfo, Arc<Emitter>, &'static str)> {
        let route = decoy.routes.get(route_index)?;
        let session_id =
            session_id.unwrap_or_else(|| SessionId::generate(self.env.as_ref()).to_string());
        let conn = ConnInfo {
            peer,
            local: route.endpoint.addr,
            transport,
            decoy_id: decoy.id.clone(),
            session_id,
            tls: None,
        };
        let actor = if peer.ip().is_unspecified() {
            None
        } else {
            actor_for(self.actor_key, peer.ip())
        };
        let stamp = DecoyStamp {
            decoy_id: decoy.id.clone(),
            persona: decoy.persona_slug.clone(),
            profile: route.instance.profile(),
            exposure: decoy.exposure,
        };
        let emitter = Arc::new(
            Emitter::new(
                self.sink.clone(),
                self.env.clone(),
                self.node.clone(),
                stamp,
                conn.clone(),
                actor,
                self.metrics.clone(),
            )
            .with_redactor(decoy.auth.clone()),
        );
        Some((conn, emitter, route.engine))
    }

    fn begin(
        &self,
        decoy: &BuiltDecoy,
        route_index: usize,
        peer: std::net::SocketAddr,
        transport: Transport,
        session_id: String,
    ) -> Option<(ConnInfo, Arc<Emitter>, SessionRecorder, &'static str)> {
        let (conn, emitter, engine) =
            self.parts(decoy, route_index, peer, transport, Some(session_id))?;
        let rec = self.recorder.start_session(conn.clone());
        Metrics::inc(&self.metrics.sessions_started);
        self.metrics.decoy(&decoy.id, DecoyCounter::Session);
        Some((conn, emitter, rec, engine))
    }

    /// An emitter for events of route `route_index` of `decoy` not tied to a datagram (timer
    /// ticks, shutdown): unspecified peer, a session id of its own.
    pub fn timer_emitter(&self, decoy: &BuiltDecoy, route_index: usize) -> Option<Arc<Emitter>> {
        let local = decoy.routes.get(route_index)?.endpoint.addr;
        let unspecified = if local.is_ipv4() {
            std::net::SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            std::net::SocketAddr::from(([0u16; 8], 0))
        };
        self.parts(decoy, route_index, unspecified, Transport::Udp, None)
            .map(|(_, e, _)| e)
    }

    /// The `budget_refused` anomaly event of a refusal notice, with the emitter to send it
    /// through (a session id of its own: no session was opened).
    pub fn refusal_event(
        &self,
        n: &crate::refusals::RefusalNotice,
    ) -> Option<(Arc<Emitter>, Event)> {
        let (_, emitter, engine) = self.parts(&n.decoy, n.route, n.peer, n.transport, None)?;
        let detail = if n.summary {
            format!("{} refused in a {} ms window", n.refused, n.window_ms)
        } else {
            format!("refused by {}", n.by.as_str())
        };
        let mut a = rsh_core::event::AnomalyDetail {
            protocol: Some(engine.to_owned()),
            code: Some("budget_refused".into()),
            detail: Some(detail),
            ..rsh_core::event::AnomalyDetail::default()
        };
        a.extra.insert(
            "budget".into(),
            serde_json::Value::String(n.by.as_str().into()),
        );
        a.extra
            .insert("refused".into(), serde_json::Value::from(n.refused));
        a.extra
            .insert("summary".into(), serde_json::Value::Bool(n.summary));
        a.extra
            .insert("window_ms".into(), serde_json::Value::from(n.window_ms));
        let mut event = emitter.event(Payload::Anomaly(a));
        event.event.action = Some("budget-refused".into());
        Some((emitter, event))
    }

    /// Starts an aggregate session on route `route_index` of `decoy`, first datagram from
    /// `peer`.
    fn new_aggregate(
        &self,
        decoy: &BuiltDecoy,
        route_index: usize,
        peer: std::net::SocketAddr,
        overflow: bool,
    ) -> Option<Arc<AggSession>> {
        let (conn, emitter, engine) = self.parts(decoy, route_index, peer, Transport::Udp, None)?;
        let rec = self.recorder.start_session(conn.clone());
        Metrics::inc(&self.metrics.sessions_started);
        self.metrics.decoy(&decoy.id, DecoyCounter::Session);
        Some(Arc::new(AggSession::new(
            conn,
            emitter,
            rec,
            engine,
            overflow,
            rsh_core::Timestamp::now(self.env.as_ref()),
            self.env.monotonic(),
        )))
    }

    #[allow(clippy::too_many_arguments)]
    async fn end(
        &self,
        emitter: &Emitter,
        rec: SessionRecorder,
        engine: &str,
        end: SessionEnd,
        panicked: bool,
        started: Duration,
        counters: &ByteCounters,
    ) -> SessionOutcome {
        let manifest = match tokio::time::timeout(FINISH_TIMEOUT, rec.finish()).await {
            Ok(Ok(f)) => Some(f.manifest_sha256.to_hex()),
            Ok(Err(e)) => {
                Metrics::inc(&self.metrics.recorder_failures);
                tracing::warn!(error = %e, "recording not finished");
                None
            }
            Err(_) => {
                Metrics::inc(&self.metrics.recorder_failures);
                tracing::warn!("recording did not finish in time");
                None
            }
        };
        let duration = self.env.monotonic().saturating_sub(started);
        let mut event = emitter.event(Payload::Connection(ConnectionEvent {
            detail: ConnectionDetail {
                phase: Some(ConnectionPhase::Close),
                close_reason: Some(end.close_reason.clone()),
                tls_upgraded: Some(end.tls_upgraded),
                engine: Some(engine.to_owned()),
                farm_node: Some(self.node.clone()),
                ..ConnectionDetail::default()
            },
            client_bytes: Some(counters.read.load(Ordering::Relaxed)),
            server_bytes: Some(counters.written.load(Ordering::Relaxed)),
            duration_ns: u64::try_from(duration.as_nanos()).ok(),
        }));
        if let Some(m) = &manifest {
            recorded(&mut event, m);
        }
        emitter.flush_dropped().await;
        emitter.emit(event).await;
        Metrics::inc(&self.metrics.sessions_ended);
        SessionOutcome {
            session_id: emitter.conn().session_id,
            close_reason: end.close_reason,
            panicked,
            manifest_sha256: manifest,
        }
    }

    /// Runs one stream session to its end.
    pub async fn run_stream(
        &self,
        accepted: Accepted,
        decoy: Arc<BuiltDecoy>,
        route_index: usize,
        permit: SessionPermit,
    ) -> Option<SessionOutcome> {
        let local = decoy.routes.get(route_index)?.endpoint.addr;
        let session_id = SessionId::generate(self.env.as_ref()).to_string();
        let cancel = decoy.session_token();
        // Registered before anything is recorded or answered: a switch engaged before this
        // keeps the session from being served, one engaged after it cancels `cancel`.
        let Ok(_live) = self.admit(&session_id, &decoy, local.ip(), &cancel) else {
            if let Some(a) = &accepted.abort {
                a.reset();
            }
            return None;
        };
        let (conn, emitter, rec, engine) = self.begin(
            &decoy,
            route_index,
            accepted.peer,
            Transport::Tcp,
            session_id,
        )?;
        let instance = decoy.routes.get(route_index)?.instance.clone();
        let started = self.env.monotonic();
        let counters = Arc::new(ByteCounters::default());
        let counting = CountingIo::new(accepted.io, counters.clone());
        let recorded = rec.wrap_connection(counting);
        let wire = recorded.handle();
        let mut open = emitter.connection_open(engine);
        if let Some(syn) = accepted.client_syn.as_deref()
            && let Some(c) = open.rshoney.connection.as_mut()
            && let Ok(v) = serde_json::to_value(syn)
        {
            // The stack's lossless SYN (headers verbatim, options in order, decoded fields)
            // as `rshoney.connection.client_syn`: rsh-core's section reads the stack's
            // serialisation unchanged; should it ever refuse it, the raw form travels in
            // `extra` under the same name.
            match serde_json::from_value::<rsh_core::event::ClientSynDetail>(v.clone()) {
                Ok(d) => c.client_syn = Some(d),
                Err(_) => {
                    c.extra.insert("client_syn".to_owned(), v);
                }
            }
        }
        emitter.emit(open).await;
        let data_listeners = self
            .data
            .get()
            .map(|h| h.session(&conn, rec.handle(), cancel.clone()));
        let ctx = SessionCtx {
            conn,
            actor: None,
            emitter: emitter.clone(),
            recorder: rec.handle(),
            wire,
            abort: accepted.abort.clone(),
            cancel: cancel.clone(),
            env: self.env.clone(),
            metrics: self.metrics.clone(),
            data_listeners,
        };
        let ctx = SessionCtx {
            actor: actor_for(self.actor_key, ctx.conn.peer.ip()),
            ..ctx
        };
        // Held until the session's last event is out.
        let _named = self.outbound.get().map(|o| {
            o.session(SessionIdentity {
                stamp: ctx.emitter.stamp().clone(),
                conn: ctx.conn.clone(),
                actor: ctx.actor.clone(),
                recorder: ctx.recorder.clone(),
                auth: decoy.auth.clone(),
            })
        });
        let max = Duration::from_millis(self.limits.max_session_ms.max(1));
        let (end, panicked, timed_out) = if cancel.is_cancelled() {
            // A switch came between: the service never sees the stream.
            drop((recorded, ctx));
            (SessionEnd::reason("cancelled"), false, false)
        } else {
            let task = tokio::spawn(instance.serve(Box::new(recorded), ctx));
            bounded(task, max, &cancel).await
        };
        if panicked {
            Metrics::inc(&self.metrics.sessions_panicked);
            tracing::warn!(decoy = %decoy.id, "service panicked; session isolated");
        }
        if timed_out {
            Metrics::inc(&self.metrics.sessions_timed_out);
        }
        if end.close_reason == "cancelled" {
            Metrics::inc(&self.metrics.sessions_aborted);
        }
        let out = self
            .end(&emitter, rec, engine, end, panicked, started, &counters)
            .await;
        drop(permit);
        Some(out)
    }

    /// Runs one datagram: records it with the guard, places its telemetry (a session of its
    /// own, or a share of an aggregate session), hands it to the service, and sends the
    /// replies the guard lets through.
    pub async fn run_datagram(
        &self,
        datagram: Datagram,
        decoy: Arc<BuiltDecoy>,
        route_index: usize,
    ) -> Option<SessionOutcome> {
        let local = decoy.routes.get(route_index)?.endpoint.addr;
        let now = self.env.monotonic();
        self.guard.inbound(
            now,
            &decoy.id,
            local,
            datagram.peer,
            datagram.payload.len(),
            &datagram.reply,
        );
        let placement = self
            .telemetry
            .place(now, &decoy.id, local, datagram.peer, |overflow| {
                self.new_aggregate(&decoy, route_index, datagram.peer, overflow)
            });
        Metrics::inc(&self.metrics.datagrams_handled);
        match placement {
            Placement::Full => {
                Metrics::inc(&self.metrics.datagram_sessions_full);
                self.run_datagram_alone(datagram, decoy, route_index).await
            }
            Placement::Aggregate(agg) => {
                if agg.overflow {
                    Metrics::inc(&self.metrics.datagram_sessions_overflow);
                } else {
                    Metrics::inc(&self.metrics.datagram_sessions_aggregated);
                }
                self.run_datagram_shared(datagram, decoy, route_index, agg)
                    .await;
                None
            }
        }
    }

    /// Runs the service on one datagram, bounded by `limits.max_session_ms`.
    async fn serve_datagram(
        &self,
        instance: Arc<dyn ServiceInstance>,
        payload: DatagramIn,
        ctx: SessionCtx,
        cancel: &CancellationToken,
    ) -> (Vec<bytes::Bytes>, SessionEnd, bool) {
        let mut task = tokio::spawn(instance.datagram(payload, ctx));
        let max = Duration::from_millis(self.limits.max_session_ms.max(1));
        let finished = tokio::select! {
            r = &mut task => Some(r),
            () = cancel.cancelled() => None,
            () = tokio::time::sleep(max) => {
                Metrics::inc(&self.metrics.sessions_timed_out);
                None
            }
        };
        let out = match finished {
            // What a stopped session would have answered is not sent.
            _ if cancel.is_cancelled() => {
                task.abort();
                (Vec::new(), SessionEnd::reason("cancelled"), false)
            }
            Some(Ok(r)) => (r, SessionEnd::reason("answered"), false),
            Some(Err(e)) => (
                Vec::new(),
                SessionEnd::reason(if e.is_panic() { "panic" } else { "aborted" }),
                e.is_panic(),
            ),
            None => {
                cancel.cancel();
                task.abort();
                let _ = task.await;
                (Vec::new(), SessionEnd::reason("max_duration"), false)
            }
        };
        if out.2 {
            Metrics::inc(&self.metrics.sessions_panicked);
        }
        out
    }

    /// Records and sends the replies the guard lets through; returns (sent, bytes, refused).
    async fn send_replies(
        &self,
        peer: std::net::SocketAddr,
        local: std::net::SocketAddr,
        reply: &Arc<dyn DatagramReply>,
        recorder: &rsh_recorder::SessionHandle,
        replies: Vec<bytes::Bytes>,
    ) -> (u64, u64, u64) {
        let (mut sent, mut bytes, mut refused) = (0u64, 0u64, 0u64);
        for r in replies {
            if let Err(why) = self.guard.reply(peer, r.len()) {
                refused = refused.saturating_add(1);
                self.count_refusal(why);
                continue;
            }
            recorder.record_datagram(peer, local, Direction::Outbound, &r);
            bytes = bytes.saturating_add(u64::try_from(r.len()).unwrap_or(u64::MAX));
            sent = sent.saturating_add(1);
            Metrics::inc(&self.metrics.datagram_replies_sent);
            if let Err(e) = reply.send(peer, r).await {
                tracing::debug!(error = %e, "datagram reply not sent");
            }
        }
        (sent, bytes, refused)
    }

    fn count_refusal(&self, why: GuardRefusal) {
        match why {
            GuardRefusal::NotRecent => Metrics::inc(&self.metrics.unsolicited_refused),
            GuardRefusal::Amplification => {
                Metrics::inc(&self.metrics.datagram_amplification_refused);
            }
        }
    }

    /// One datagram as a session of its own.
    async fn run_datagram_alone(
        &self,
        datagram: Datagram,
        decoy: Arc<BuiltDecoy>,
        route_index: usize,
    ) -> Option<SessionOutcome> {
        let local = decoy.routes.get(route_index)?.endpoint.addr;
        let session_id = SessionId::generate(self.env.as_ref()).to_string();
        let cancel = decoy.session_token();
        let _live = self.admit(&session_id, &decoy, local.ip(), &cancel).ok()?;
        let (conn, emitter, rec, engine) = self.begin(
            &decoy,
            route_index,
            datagram.peer,
            Transport::Udp,
            session_id,
        )?;
        let instance = decoy.routes.get(route_index)?.instance.clone();
        let started = self.env.monotonic();
        let counters = ByteCounters::default();
        add(&counters.read, datagram.payload.len());
        rec.record_datagram(
            datagram.peer,
            conn.local,
            Direction::Inbound,
            &datagram.payload,
        );
        emitter.emit(emitter.connection_open(engine)).await;
        let ctx = SessionCtx {
            actor: actor_for(self.actor_key, conn.peer.ip()),
            conn: conn.clone(),
            emitter: emitter.clone(),
            recorder: rec.handle(),
            wire: None,
            abort: None,
            cancel: cancel.clone(),
            env: self.env.clone(),
            metrics: self.metrics.clone(),
            data_listeners: None,
        };
        let payload = DatagramIn {
            payload: datagram.payload.clone(),
        };
        let (replies, end, panicked) = self.serve_datagram(instance, payload, ctx, &cancel).await;
        let (_, bytes, _) = self
            .send_replies(
                datagram.peer,
                conn.local,
                &datagram.reply,
                &rec.handle(),
                replies,
            )
            .await;
        counters.written.fetch_add(bytes, Ordering::Relaxed);
        let end = if end.close_reason == "answered" && counters.written.load(Ordering::Relaxed) == 0
        {
            SessionEnd::reason("no_reply")
        } else {
            end
        };
        Some(
            self.end(&emitter, rec, engine, end, panicked, started, &counters)
                .await,
        )
    }

    /// One datagram as a share of an aggregate session: recorded in it, no events of its
    /// own from the node.
    async fn run_datagram_shared(
        &self,
        datagram: Datagram,
        decoy: Arc<BuiltDecoy>,
        route_index: usize,
        agg: Arc<AggSession>,
    ) {
        let Some((conn, emitter, _)) = self.parts(
            &decoy,
            route_index,
            datagram.peer,
            Transport::Udp,
            Some(agg.conn.session_id.clone()),
        ) else {
            return;
        };
        let Some(instance) = decoy.routes.get(route_index).map(|r| r.instance.clone()) else {
            return;
        };
        let cancel = decoy.session_token();
        let Ok(_live) = self.admit(&conn.session_id, &decoy, conn.local.ip(), &cancel) else {
            return;
        };
        let len = u64::try_from(datagram.payload.len()).unwrap_or(u64::MAX);
        agg.datagrams.fetch_add(1, Ordering::Relaxed);
        agg.bytes_in.fetch_add(len, Ordering::Relaxed);
        agg.source(datagram.peer.ip());
        agg.handle.record_datagram(
            datagram.peer,
            conn.local,
            Direction::Inbound,
            &datagram.payload,
        );
        let ctx = SessionCtx {
            actor: actor_for(self.actor_key, conn.peer.ip()),
            conn: conn.clone(),
            emitter,
            recorder: agg.handle.clone(),
            wire: None,
            abort: None,
            cancel: cancel.clone(),
            env: self.env.clone(),
            metrics: self.metrics.clone(),
            data_listeners: None,
        };
        let payload = DatagramIn {
            payload: datagram.payload.clone(),
        };
        let (replies, end, _) = self.serve_datagram(instance, payload, ctx, &cancel).await;
        if end.close_reason != "answered" {
            agg.failures.fetch_add(1, Ordering::Relaxed);
        }
        let (sent, bytes, refused) = self
            .send_replies(
                datagram.peer,
                conn.local,
                &datagram.reply,
                &agg.handle,
                replies,
            )
            .await;
        agg.replies.fetch_add(sent, Ordering::Relaxed);
        agg.bytes_out.fetch_add(bytes, Ordering::Relaxed);
        agg.refused_sends.fetch_add(refused, Ordering::Relaxed);
    }

    /// Sends what an instance's timer returned, through the guard: each send must go to a
    /// peer that recently sent to its decoy address (one of `routes`, the instance's route
    /// indexes on `decoy`), within the amplification ratio and the per-tick cap. Sends are
    /// recorded in the peer's aggregate session (or the surface's overflow session).
    pub async fn send_unsolicited(
        &self,
        decoy: &Arc<BuiltDecoy>,
        routes: &[usize],
        outs: Vec<DatagramOut>,
    ) {
        let cap = self.limits.datagram.max_sends_per_tick;
        for (i, out) in outs.into_iter().enumerate() {
            if i >= cap {
                Metrics::inc(&self.metrics.unsolicited_over_tick_cap);
                continue;
            }
            let route = routes.iter().copied().find(|r| {
                decoy.routes.get(*r).is_some_and(|route| {
                    route.endpoint.addr == out.local && route.endpoint.transport == Transport::Udp
                })
            });
            let Some(route) = route else {
                Metrics::inc(&self.metrics.unsolicited_refused);
                continue;
            };
            let killed = self
                .safety
                .get()
                .is_some_and(|s| s.blocked(&decoy.id, out.local.ip()).is_some());
            if killed {
                Metrics::inc(&self.metrics.unsolicited_refused);
                continue;
            }
            let now = self.env.monotonic();
            let reply =
                match self
                    .guard
                    .unsolicited(now, &decoy.id, out.local, out.peer, out.bytes.len())
                {
                    Ok(r) => r,
                    Err(why) => {
                        self.count_refusal(why);
                        continue;
                    }
                };
            let agg =
                self.telemetry
                    .place_unsolicited(now, &decoy.id, out.local, out.peer, |overflow| {
                        self.new_aggregate(decoy, route, out.peer, overflow)
                    });
            if let Some(agg) = agg {
                agg.handle
                    .record_datagram(out.peer, out.local, Direction::Outbound, &out.bytes);
                agg.unsolicited.fetch_add(1, Ordering::Relaxed);
                agg.unsolicited_bytes.fetch_add(
                    u64::try_from(out.bytes.len()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
            }
            Metrics::inc(&self.metrics.unsolicited_sent);
            if let Err(e) = reply.send(out.peer, out.bytes).await {
                tracing::debug!(error = %e, "unsolicited datagram not sent");
            }
        }
    }

    /// Housekeeping of the datagram path: forgets silent peers, closes the aggregate
    /// sessions whose window ended (all of them when `all`), finishes their recordings and
    /// publishes their summaries.
    pub async fn datagram_housekeeping(&self, all: bool) {
        let now = self.env.monotonic();
        self.guard.sweep(now);
        for agg in self.telemetry.due(now, all) {
            self.finish_aggregate(&agg).await;
        }
    }

    async fn finish_aggregate(&self, agg: &AggSession) {
        let Some(rec) = agg.take_recorder() else {
            return;
        };
        let manifest = match tokio::time::timeout(FINISH_TIMEOUT, rec.finish()).await {
            Ok(Ok(f)) => Some(f.manifest_sha256.to_hex()),
            Ok(Err(e)) => {
                Metrics::inc(&self.metrics.recorder_failures);
                tracing::warn!(error = %e, "aggregate recording not finished");
                None
            }
            Err(_) => {
                Metrics::inc(&self.metrics.recorder_failures);
                None
            }
        };
        let wall = rsh_core::Timestamp::now(self.env.as_ref());
        let duration = self.env.monotonic().saturating_sub(agg.started);
        let mut detail = ConnectionDetail {
            phase: Some(ConnectionPhase::Close),
            close_reason: Some(
                if agg.overflow {
                    "overflow"
                } else {
                    "aggregated"
                }
                .to_owned(),
            ),
            tls_upgraded: Some(false),
            engine: Some(agg.engine.to_owned()),
            farm_node: Some(self.node.clone()),
            ..ConnectionDetail::default()
        };
        detail.extra.insert("aggregate".into(), agg.summary(wall));
        let l = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let mut event = agg.emitter.event(Payload::Connection(ConnectionEvent {
            detail,
            client_bytes: Some(l(&agg.bytes_in)),
            server_bytes: Some(l(&agg.bytes_out).saturating_add(l(&agg.unsolicited_bytes))),
            duration_ns: u64::try_from(duration.as_nanos()).ok(),
        }));
        event.event.action = Some("datagram-summary".into());
        event.event.start = Some(agg.started_wall);
        event.event.end = Some(wall);
        if agg.overflow {
            event.source = None;
            event.rshoney.actor = None;
        }
        if let Some(m) = &manifest {
            recorded(&mut event, m);
        }
        agg.emitter.flush_dropped().await;
        agg.emitter.emit(event).await;
        Metrics::inc(&self.metrics.sessions_ended);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_keys() {
        let ip: IpAddr = "192.0.2.77".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        assert_eq!(
            actor_for(ActorKey::SourceAddress, ip).as_deref(),
            Some("192.0.2.77")
        );
        assert_eq!(
            actor_for(ActorKey::SourcePrefix, ip).as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(actor_for(ActorKey::None, ip), None);
        let v6: IpAddr = "2001:db8:1:2:3::4"
            .parse()
            .unwrap_or(IpAddr::from([0u16; 8]));
        assert_eq!(
            actor_for(ActorKey::SourcePrefix, v6).as_deref(),
            Some("2001:db8:1:2::/64")
        );
    }
}
