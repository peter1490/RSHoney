//! The session pipeline every connection and datagram goes through.
//!
//! 1. identifiers (rsh-core session id) and the connection's identity (`local` is the
//!    logical decoy address);
//! 2. byte counting and recording (the recorder wraps the stream; the service never sees
//!    the raw socket);
//! 3. a `connection open` event, then the service, in its own task so that a panic stays
//!    inside the session, bounded by `limits.max_session_ms` and cancelled by drain, decoy
//!    removal or kill switch;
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
use rsh_core::event::{Capture, ConnectionDetail, ConnectionEvent, ConnectionPhase, Payload};
use rsh_core::ids::SessionId;
use rsh_core::ports::EventSink;
use rsh_recorder::{Direction, Recorder, SessionRecorder};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::budget::SessionPermit;
use crate::config::{ActorKey, LimitsConfig};
use crate::decoy::BuiltDecoy;
use crate::events::{DecoyStamp, Emitter};
use crate::frontend::{Accepted, Datagram};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::{DatagramIn, SessionCtx, SessionEnd};

/// How long a service may take to stop after its session is cancelled for running too long.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// Longest wait for the recorder to seal a session.
const FINISH_TIMEOUT: Duration = Duration::from_secs(30);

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
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

async fn bounded(
    mut task: JoinHandle<SessionEnd>,
    max: Duration,
    cancel: &CancellationToken,
) -> (SessionEnd, bool, bool) {
    match tokio::time::timeout(max, &mut task).await {
        Ok(Ok(end)) => (end, false, false),
        Ok(Err(e)) => (
            SessionEnd::reason(if e.is_panic() { "panic" } else { "aborted" }),
            e.is_panic(),
            false,
        ),
        Err(_) => {
            cancel.cancel();
            let panicked = match tokio::time::timeout(STOP_GRACE, &mut task).await {
                Ok(Ok(_)) => false,
                Ok(Err(e)) => e.is_panic(),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    false
                }
            };
            let mut end = SessionEnd::reason("max_duration");
            end.tls_upgraded = false;
            (end, panicked, true)
        }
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
        Self {
            node: node.into(),
            sink,
            recorder,
            env,
            metrics,
            limits,
            actor_key,
        }
    }

    /// The recorder.
    pub fn recorder(&self) -> &Arc<Recorder> {
        &self.recorder
    }

    fn begin(
        &self,
        decoy: &BuiltDecoy,
        route_index: usize,
        peer: std::net::SocketAddr,
        transport: Transport,
    ) -> Option<(ConnInfo, Arc<Emitter>, SessionRecorder, &'static str)> {
        let route = decoy.routes.get(route_index)?;
        let session_id = SessionId::generate(self.env.as_ref()).to_string();
        let conn = ConnInfo {
            peer,
            local: route.endpoint.addr,
            transport,
            decoy_id: decoy.id.clone(),
            session_id,
            tls: None,
        };
        let actor = actor_for(self.actor_key, peer.ip());
        let stamp = DecoyStamp {
            decoy_id: decoy.id.clone(),
            persona: decoy.persona_slug.clone(),
            profile: route.instance.profile(),
            exposure: decoy.exposure,
        };
        let emitter = Arc::new(Emitter::new(
            self.sink.clone(),
            self.env.clone(),
            self.node.clone(),
            stamp,
            conn.clone(),
            actor,
            self.metrics.clone(),
        ));
        let rec = self.recorder.start_session(conn.clone());
        Metrics::inc(&self.metrics.sessions_started);
        self.metrics.decoy(&decoy.id, DecoyCounter::Session);
        Some((conn, emitter, rec, route.engine))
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
            event
                .rshoney
                .capture
                .get_or_insert_with(Capture::default)
                .extra
                .insert(
                    "manifest_sha256".into(),
                    serde_json::Value::String(m.clone()),
                );
        }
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
        let (conn, emitter, rec, engine) =
            self.begin(&decoy, route_index, accepted.peer, Transport::Tcp)?;
        let instance = decoy.routes.get(route_index)?.instance.clone();
        let started = self.env.monotonic();
        let counters = Arc::new(ByteCounters::default());
        let counting = CountingIo::new(accepted.io, counters.clone());
        let recorded = rec.wrap_connection(counting);
        let wire = recorded.handle();
        emitter.emit(emitter.connection_open(engine)).await;
        let cancel = decoy.session_token();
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
        };
        let ctx = SessionCtx {
            actor: actor_for(self.actor_key, ctx.conn.peer.ip()),
            ..ctx
        };
        let task = tokio::spawn(instance.serve(Box::new(recorded), ctx));
        let max = Duration::from_millis(self.limits.max_session_ms.max(1));
        let (end, panicked, timed_out) = bounded(task, max, &cancel).await;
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

    /// Runs one datagram as a session: record, hand to the service, send and record the
    /// replies, finish.
    pub async fn run_datagram(
        &self,
        datagram: Datagram,
        decoy: Arc<BuiltDecoy>,
        route_index: usize,
    ) -> Option<SessionOutcome> {
        let (conn, emitter, rec, engine) =
            self.begin(&decoy, route_index, datagram.peer, Transport::Udp)?;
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
        let cancel = decoy.session_token();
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
        };
        Metrics::inc(&self.metrics.datagrams_handled);
        let payload = DatagramIn {
            payload: datagram.payload.clone(),
        };
        let mut task = tokio::spawn(instance.datagram(payload, ctx));
        let max = Duration::from_millis(self.limits.max_session_ms.max(1));
        let (replies, end, panicked) = match tokio::time::timeout(max, &mut task).await {
            Ok(Ok(r)) => (r, SessionEnd::reason("answered"), false),
            Ok(Err(e)) => (
                Vec::new(),
                SessionEnd::reason(if e.is_panic() { "panic" } else { "aborted" }),
                e.is_panic(),
            ),
            Err(_) => {
                cancel.cancel();
                task.abort();
                let _ = task.await;
                Metrics::inc(&self.metrics.sessions_timed_out);
                (Vec::new(), SessionEnd::reason("max_duration"), false)
            }
        };
        if panicked {
            Metrics::inc(&self.metrics.sessions_panicked);
        }
        for r in replies {
            rec.record_datagram(datagram.peer, conn.local, Direction::Outbound, &r);
            add(&counters.written, r.len());
            if let Err(e) = datagram.reply.send(datagram.peer, r).await {
                tracing::debug!(error = %e, "datagram reply not sent");
            }
        }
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
