//! Relaying attacker traffic to a twin, with a tap on every chunk.
//!
//! * **Stream mode** ([`relay_stream`]): bidirectional copy between the attacker's
//!   [`rsh_base::Io`] and a twin service, until both sides close, a limit is reached, or the
//!   lease is revoked.
//! * **Exchange mode** ([`exchange`]): one request's bytes to the twin, the response bytes and
//!   timing back, for the miss-to-twin learning loop.
//!
//! Every chunk read in either direction is passed to the [`RelayTap`] with its timestamp
//! (from [`rsh_base::Env`]) before it is forwarded. Limits on duration, inactivity, bytes and
//! bandwidth are explicit; timers use tokio, recorded timestamps use the `Env`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rsh_base::{Env, Io};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::RelayError;
use crate::events::{LimitKind, TwinEvent, TwinEventRecord, TwinObserver, unix_ms};
use crate::id::TwinId;
use crate::pool::{ActivityHandle, TwinLease};

/// Direction of a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Attacker (or caller) to twin.
    ToTwin,
    /// Twin to attacker (or caller).
    FromTwin,
}

/// Which side of the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Attacker,
    Twin,
}

/// One chunk seen by the tap.
#[derive(Debug)]
pub struct TapChunk<'a> {
    pub session_id: &'a str,
    pub twin_id: &'a TwinId,
    pub service: &'a str,
    pub direction: Direction,
    /// Monotonic time of the read.
    pub monotonic: Duration,
    /// Wall-clock time of the read, milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
    /// Bytes already seen in this direction before this chunk.
    pub offset: u64,
    /// The bytes as read, losslessly.
    pub data: &'a [u8],
    /// How many of `data` were forwarded; smaller than `data.len()` when a byte limit cut the
    /// chunk.
    pub forwarded: usize,
}

/// Receives every relayed chunk. Must be quick: copy or queue, never block.
pub trait RelayTap: Send + Sync + 'static {
    fn on_chunk(&self, chunk: &TapChunk<'_>);
}

/// A tap that discards chunks.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullTap;

impl RelayTap for NullTap {
    fn on_chunk(&self, _chunk: &TapChunk<'_>) {}
}

/// A chunk kept by [`RecordingTap`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedChunk {
    pub direction: Direction,
    pub monotonic_us: u64,
    pub offset: u64,
    pub data: Vec<u8>,
    pub forwarded: usize,
}

/// A tap that keeps chunks in memory up to a byte budget. For tests and small tools.
#[derive(Debug)]
pub struct RecordingTap {
    max_bytes: usize,
    inner: Mutex<(usize, Vec<RecordedChunk>)>,
}

impl RecordingTap {
    /// Keeps chunks until `max_bytes` of data are stored.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: Mutex::new((0, Vec::new())),
        }
    }

    /// Recorded chunks.
    pub fn chunks(&self) -> Vec<RecordedChunk> {
        self.inner.lock().1.clone()
    }

    /// Concatenated bytes of one direction.
    pub fn bytes(&self, direction: Direction) -> Vec<u8> {
        self.inner
            .lock()
            .1
            .iter()
            .filter(|c| c.direction == direction)
            .flat_map(|c| c.data.iter().copied())
            .collect()
    }
}

impl RelayTap for RecordingTap {
    fn on_chunk(&self, chunk: &TapChunk<'_>) {
        let mut inner = self.inner.lock();
        if inner.0.saturating_add(chunk.data.len()) > self.max_bytes {
            return;
        }
        inner.0 = inner.0.saturating_add(chunk.data.len());
        inner.1.push(RecordedChunk {
            direction: chunk.direction,
            monotonic_us: u64::try_from(chunk.monotonic.as_micros()).unwrap_or(u64::MAX),
            offset: chunk.offset,
            data: chunk.data.to_vec(),
            forwarded: chunk.forwarded,
        });
    }
}

/// Limits of a stream relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLimits {
    /// Total relay time.
    pub max_duration_ms: u64,
    /// No byte in either direction for this long ends the relay.
    pub idle_timeout_ms: u64,
    pub max_bytes_to_twin: u64,
    pub max_bytes_from_twin: u64,
    /// Read buffer per direction (64 B to 1 MiB).
    pub chunk_size: usize,
    /// Connecting to the twin service.
    pub connect_timeout_ms: u64,
    /// Graceful shutdown of each side at the end.
    pub shutdown_timeout_ms: u64,
    /// Per-direction bandwidth cap. `None`: no cap beyond the twin's own.
    #[serde(default)]
    pub bandwidth_bytes_per_sec: Option<u64>,
}

impl RelayLimits {
    /// Checks every bound is positive and the chunk size sane.
    pub fn validate(&self) -> Result<(), RelayError> {
        if [
            self.max_duration_ms,
            self.idle_timeout_ms,
            self.max_bytes_to_twin,
            self.max_bytes_from_twin,
            self.connect_timeout_ms,
            self.shutdown_timeout_ms,
        ]
        .contains(&0)
            || self.bandwidth_bytes_per_sec == Some(0)
        {
            return Err(RelayError::Limits("limits must be positive".into()));
        }
        if !(64..=1 << 20).contains(&self.chunk_size) {
            return Err(RelayError::Limits("chunk_size must be 64..=1048576".into()));
        }
        Ok(())
    }

    /// These limits with the lease's bandwidth cap applied (the smaller wins).
    pub fn for_lease(&self, lease: &TwinLease) -> Self {
        let lease_bw = lease.limits().bandwidth_bytes_per_sec();
        let mut out = self.clone();
        out.bandwidth_bytes_per_sec = Some(match self.bandwidth_bytes_per_sec {
            Some(b) => b.min(lease_bw),
            None => lease_bw,
        });
        out
    }
}

/// Limits of an exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeLimits {
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub connect_timeout_ms: u64,
    /// Writing the request.
    pub write_timeout_ms: u64,
    /// Waiting for the first response byte.
    pub first_byte_timeout_ms: u64,
    /// Once some bytes arrived, this much silence ends the response.
    pub quiet_ms: u64,
    /// Whole exchange.
    pub total_timeout_ms: u64,
    /// Read buffer (64 B to 1 MiB).
    pub chunk_size: usize,
    /// Shut down the write side after sending the request.
    #[serde(default)]
    pub half_close_after_request: bool,
}

impl ExchangeLimits {
    /// Checks every bound is positive and the chunk size sane.
    pub fn validate(&self) -> Result<(), RelayError> {
        if [
            self.connect_timeout_ms,
            self.write_timeout_ms,
            self.first_byte_timeout_ms,
            self.quiet_ms,
            self.total_timeout_ms,
        ]
        .contains(&0)
            || self.max_request_bytes == 0
            || self.max_response_bytes == 0
        {
            return Err(RelayError::Limits("limits must be positive".into()));
        }
        if !(64..=1 << 20).contains(&self.chunk_size) {
            return Err(RelayError::Limits("chunk_size must be 64..=1048576".into()));
        }
        Ok(())
    }
}

/// Decides when a response is complete (for example from an HTTP `Content-Length`). Without
/// one, an exchange ends when the twin closes, falls quiet, or a limit is reached.
pub trait ResponseBoundary: Send + Sync {
    /// Whether `response` (everything received so far) is complete.
    fn is_complete(&self, response: &[u8]) -> bool;
}

/// Everything a relay needs besides the streams.
#[derive(Clone)]
pub struct RelayContext {
    pub session_id: String,
    pub twin_id: TwinId,
    pub service: String,
    pub env: Arc<dyn Env>,
    pub tap: Arc<dyn RelayTap>,
    pub observer: Arc<dyn TwinObserver>,
    /// Fires when the session is revoked; the relay stops.
    pub cancel: CancellationToken,
    /// Updated on every chunk, for the pool's idle limit.
    pub activity: Option<ActivityHandle>,
}

impl std::fmt::Debug for RelayContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayContext")
            .field("session_id", &self.session_id)
            .field("twin_id", &self.twin_id)
            .field("service", &self.service)
            .finish()
    }
}

impl RelayContext {
    /// A context bound to a lease: its session, twin, revocation and activity clock.
    pub fn for_lease(
        lease: &TwinLease,
        service: &str,
        env: Arc<dyn Env>,
        tap: Arc<dyn RelayTap>,
        observer: Arc<dyn TwinObserver>,
    ) -> Self {
        Self {
            session_id: lease.session_id().to_owned(),
            twin_id: lease.twin_id().clone(),
            service: service.to_owned(),
            env,
            tap,
            observer,
            cancel: lease.revoked(),
            activity: Some(lease.activity()),
        }
    }

    fn emit(&self, event: TwinEvent) {
        self.observer
            .on_event(&TwinEventRecord::new(self.env.now(), event));
    }
}

/// Relay mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    Stream,
    Exchange,
}

/// How a relay ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "end", rename_all = "snake_case")]
pub enum RelayEnd {
    /// Both sides closed (stream), or the twin closed after responding (exchange).
    Closed,
    /// The [`ResponseBoundary`] declared the response complete.
    Complete,
    /// The twin fell quiet after responding.
    Quiet,
    /// The session was revoked.
    Cancelled,
    /// A limit was reached.
    Limit { limit: LimitKind },
    /// An I/O error on one side.
    Error { side: Side, detail: String },
}

/// Summary of one relay, emitted as [`TwinEvent::RelayFinished`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySummary {
    pub mode: RelayMode,
    pub session_id: String,
    pub twin_id: TwinId,
    pub service: String,
    pub bytes_to_twin: u64,
    pub bytes_from_twin: u64,
    pub chunks_to_twin: u64,
    pub chunks_from_twin: u64,
    pub started_at_unix_ms: u64,
    pub duration_us: u64,
    pub end: RelayEnd,
}

#[derive(Default)]
struct DirCounters {
    bytes: AtomicU64,
    chunks: AtomicU64,
}

struct Shared<'a> {
    ctx: &'a RelayContext,
    start: Instant,
    last_activity_ns: AtomicU64,
    to_twin: DirCounters,
    from_twin: DirCounters,
}

impl<'a> Shared<'a> {
    fn new(ctx: &'a RelayContext) -> Self {
        Self {
            ctx,
            start: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            to_twin: DirCounters::default(),
            from_twin: DirCounters::default(),
        }
    }

    fn counters(&self, dir: Direction) -> &DirCounters {
        match dir {
            Direction::ToTwin => &self.to_twin,
            Direction::FromTwin => &self.from_twin,
        }
    }

    fn last_activity(&self) -> Instant {
        self.start + Duration::from_nanos(self.last_activity_ns.load(Ordering::Relaxed))
    }

    /// Taps a chunk and records activity.
    fn observe(&self, dir: Direction, offset: u64, data: &[u8], forwarded: usize) {
        let ctx = self.ctx;
        let elapsed = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last_activity_ns.store(elapsed, Ordering::Relaxed);
        if let Some(a) = &ctx.activity {
            a.touch();
        }
        ctx.tap.on_chunk(&TapChunk {
            session_id: &ctx.session_id,
            twin_id: &ctx.twin_id,
            service: &ctx.service,
            direction: dir,
            monotonic: ctx.env.monotonic(),
            at_unix_ms: unix_ms(ctx.env.now()),
            offset,
            data,
            forwarded,
        });
        let c = self.counters(dir);
        c.chunks.fetch_add(1, Ordering::Relaxed);
        c.bytes.fetch_add(
            u64::try_from(forwarded).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

enum PumpEnd {
    Eof,
    Limit,
    ReadError(String),
    WriteError(String),
}

async fn pump<R, W>(
    dir: Direction,
    r: &mut R,
    w: &mut W,
    max_bytes: u64,
    limits: &RelayLimits,
    sh: &Shared<'_>,
) -> PumpEnd
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; limits.chunk_size];
    let mut total: u64 = 0;
    let started = Instant::now();
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) => {
                let _ = tokio::time::timeout(
                    Duration::from_millis(limits.shutdown_timeout_ms),
                    w.shutdown(),
                )
                .await;
                return PumpEnd::Eof;
            }
            Ok(n) => n,
            Err(e) => return PumpEnd::ReadError(e.to_string()),
        };
        let data = buf.get(..n).unwrap_or(&[]);
        let remaining = max_bytes.saturating_sub(total);
        let forwarded = usize::try_from(remaining.min(u64::try_from(n).unwrap_or(u64::MAX)))
            .unwrap_or(n)
            .min(n);
        sh.observe(dir, total, data, forwarded);
        if forwarded > 0 {
            let part = data.get(..forwarded).unwrap_or(&[]);
            if let Err(e) = w.write_all(part).await {
                return PumpEnd::WriteError(e.to_string());
            }
            if let Err(e) = w.flush().await {
                return PumpEnd::WriteError(e.to_string());
            }
        }
        total = total.saturating_add(u64::try_from(forwarded).unwrap_or(u64::MAX));
        if forwarded < n {
            return PumpEnd::Limit;
        }
        if let Some(rate) = limits.bandwidth_bytes_per_sec {
            // Earliest time at which `total` bytes are within the rate.
            let due = Duration::from_secs_f64(total as f64 / rate as f64);
            let elapsed = started.elapsed();
            if due > elapsed {
                tokio::time::sleep(due.saturating_sub(elapsed)).await;
            }
        }
    }
}

fn duration_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn finish(
    ctx: &RelayContext,
    mode: RelayMode,
    started_wall: u64,
    started_mono: Duration,
    to_twin: (u64, u64),
    from_twin: (u64, u64),
    end: RelayEnd,
) -> RelaySummary {
    let summary = RelaySummary {
        mode,
        session_id: ctx.session_id.clone(),
        twin_id: ctx.twin_id.clone(),
        service: ctx.service.clone(),
        bytes_to_twin: to_twin.0,
        chunks_to_twin: to_twin.1,
        bytes_from_twin: from_twin.0,
        chunks_from_twin: from_twin.1,
        started_at_unix_ms: started_wall,
        duration_us: duration_us(ctx.env.monotonic().saturating_sub(started_mono)),
        end,
    };
    if let RelayEnd::Limit { limit } = &summary.end {
        ctx.emit(TwinEvent::LimitHit {
            limit: *limit,
            session_id: Some(ctx.session_id.clone()),
            twin_id: Some(ctx.twin_id.clone()),
            kind: None,
        });
    }
    ctx.emit(TwinEvent::RelayFinished {
        summary: summary.clone(),
    });
    summary
}

/// Connects to `service` on the lease's twin within `timeout`.
pub async fn connect_service(
    lease: &TwinLease,
    service: &str,
    timeout: Duration,
) -> Result<TcpStream, RelayError> {
    if lease.is_revoked() {
        return Err(RelayError::Revoked);
    }
    let addr = lease
        .endpoint(service)
        .ok_or_else(|| RelayError::UnknownService(service.to_owned()))?;
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            Ok(s)
        }
        Ok(Err(e)) => Err(RelayError::Connect {
            service: service.to_owned(),
            detail: e.to_string(),
        }),
        Err(_) => Err(RelayError::ConnectTimeout {
            service: service.to_owned(),
            after: timeout,
        }),
    }
}

/// Relays `attacker` ⇄ `twin` until both close, a limit is reached, or `ctx.cancel` fires.
/// Both streams are shut down and dropped before returning. Errors only on invalid limits or
/// an already revoked session; everything else is reported in the summary.
pub async fn relay_stream<A: Io, T: Io>(
    attacker: A,
    twin: T,
    ctx: &RelayContext,
    limits: &RelayLimits,
) -> Result<RelaySummary, RelayError> {
    limits.validate()?;
    if ctx.cancel.is_cancelled() {
        return Err(RelayError::Revoked);
    }
    let started_wall = unix_ms(ctx.env.now());
    let started_mono = ctx.env.monotonic();
    let sh = Shared::new(ctx);
    let idle_timeout = Duration::from_millis(limits.idle_timeout_ms);
    let (mut ar, mut aw) = tokio::io::split(attacker);
    let (mut tr, mut tw) = tokio::io::split(twin);
    let end = {
        let up = pump(
            Direction::ToTwin,
            &mut ar,
            &mut tw,
            limits.max_bytes_to_twin,
            limits,
            &sh,
        );
        let down = pump(
            Direction::FromTwin,
            &mut tr,
            &mut aw,
            limits.max_bytes_from_twin,
            limits,
            &sh,
        );
        tokio::pin!(up, down);
        let deadline = tokio::time::sleep(Duration::from_millis(limits.max_duration_ms));
        tokio::pin!(deadline);
        let idle = tokio::time::sleep(idle_timeout);
        tokio::pin!(idle);
        let mut up_done = false;
        let mut down_done = false;
        loop {
            tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => break RelayEnd::Cancelled,
                () = &mut deadline => break RelayEnd::Limit { limit: LimitKind::RelayDuration },
                () = &mut idle => {
                    let until = sh.last_activity() + idle_timeout;
                    if Instant::now() >= until {
                        break RelayEnd::Limit { limit: LimitKind::RelayIdle };
                    }
                    idle.as_mut().reset(until);
                }
                e = &mut up, if !up_done => {
                    up_done = true;
                    match e {
                        PumpEnd::Eof if down_done => break RelayEnd::Closed,
                        PumpEnd::Eof => {}
                        PumpEnd::Limit => break RelayEnd::Limit { limit: LimitKind::BytesToTwin },
                        PumpEnd::ReadError(detail) => break RelayEnd::Error { side: Side::Attacker, detail },
                        PumpEnd::WriteError(detail) => break RelayEnd::Error { side: Side::Twin, detail },
                    }
                }
                e = &mut down, if !down_done => {
                    down_done = true;
                    match e {
                        PumpEnd::Eof if up_done => break RelayEnd::Closed,
                        PumpEnd::Eof => {}
                        PumpEnd::Limit => break RelayEnd::Limit { limit: LimitKind::BytesFromTwin },
                        PumpEnd::ReadError(detail) => break RelayEnd::Error { side: Side::Twin, detail },
                        PumpEnd::WriteError(detail) => break RelayEnd::Error { side: Side::Attacker, detail },
                    }
                }
            }
        }
    };
    let grace = Duration::from_millis(limits.shutdown_timeout_ms);
    let _ = tokio::time::timeout(grace, tw.shutdown()).await;
    let _ = tokio::time::timeout(grace, aw.shutdown()).await;
    drop((ar, aw, tr, tw));
    let load = |c: &DirCounters| {
        (
            c.bytes.load(Ordering::Relaxed),
            c.chunks.load(Ordering::Relaxed),
        )
    };
    Ok(finish(
        ctx,
        RelayMode::Stream,
        started_wall,
        started_mono,
        load(&sh.to_twin),
        load(&sh.from_twin),
        end,
    ))
}

/// Connects to `service` on the lease's twin and relays `attacker` to it.
pub async fn relay_to_lease<A: Io>(
    attacker: A,
    lease: &TwinLease,
    service: &str,
    ctx: &RelayContext,
    limits: &RelayLimits,
) -> Result<RelaySummary, RelayError> {
    limits.validate()?;
    let limits = limits.for_lease(lease);
    let twin = connect_service(
        lease,
        service,
        Duration::from_millis(limits.connect_timeout_ms),
    )
    .await?;
    relay_stream(attacker, twin, ctx, &limits).await
}

/// Result of an exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeOutcome {
    /// Response bytes, exactly as received (up to the limit).
    pub response: Bytes,
    /// Time from the end of the request write to the first response byte.
    pub first_byte_after: Option<Duration>,
    /// Time from the start of the request write to the end of the exchange.
    pub total: Duration,
    /// The relay summary (also emitted as an event).
    pub summary: RelaySummary,
}

/// Sends `request` to `twin` and collects the response.
pub async fn exchange<T: Io>(
    mut twin: T,
    request: &[u8],
    ctx: &RelayContext,
    limits: &ExchangeLimits,
    boundary: Option<&dyn ResponseBoundary>,
) -> Result<ExchangeOutcome, RelayError> {
    limits.validate()?;
    if request.len() > limits.max_request_bytes {
        return Err(RelayError::Limits(format!(
            "request of {} bytes exceeds {}",
            request.len(),
            limits.max_request_bytes
        )));
    }
    if ctx.cancel.is_cancelled() {
        return Err(RelayError::Revoked);
    }
    let started_wall = unix_ms(ctx.env.now());
    let t0 = ctx.env.monotonic();
    let sh = Shared::new(ctx);
    sh.observe(Direction::ToTwin, 0, request, request.len());
    let write = async {
        twin.write_all(request).await?;
        twin.flush().await?;
        if limits.half_close_after_request {
            twin.shutdown().await?;
        }
        Ok::<_, std::io::Error>(())
    };
    // A twin that does not read must not keep a revoked session waiting.
    let sent = tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => None,
        r = tokio::time::timeout(Duration::from_millis(limits.write_timeout_ms), write) => Some(r),
    };
    match sent {
        None | Some(Ok(Ok(()))) => {}
        Some(Ok(Err(e))) => return Err(RelayError::Send(e.to_string())),
        Some(Err(_)) => return Err(RelayError::Send("write timed out".into())),
    }
    let t_sent = ctx.env.monotonic();
    let total_deadline = Instant::now() + Duration::from_millis(limits.total_timeout_ms);
    let mut response = BytesMut::new();
    let mut buf = vec![0u8; limits.chunk_size];
    let mut first_byte_after = None;
    let end = loop {
        let wait = if response.is_empty() {
            limits.first_byte_timeout_ms
        } else {
            limits.quiet_ms
        };
        let wait_until = (Instant::now() + Duration::from_millis(wait)).min(total_deadline);
        let read = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => break RelayEnd::Cancelled,
            r = tokio::time::timeout_at(wait_until, twin.read(&mut buf)) => r,
        };
        match read {
            Err(_) => {
                break if Instant::now() >= total_deadline || response.is_empty() {
                    RelayEnd::Limit {
                        limit: LimitKind::ExchangeTime,
                    }
                } else {
                    RelayEnd::Quiet
                };
            }
            Ok(Ok(0)) => break RelayEnd::Closed,
            Ok(Ok(n)) => {
                if first_byte_after.is_none() {
                    first_byte_after = Some(ctx.env.monotonic().saturating_sub(t_sent));
                }
                let data = buf.get(..n).unwrap_or(&[]);
                let room = limits.max_response_bytes.saturating_sub(response.len());
                let take = room.min(n);
                let offset = u64::try_from(response.len()).unwrap_or(u64::MAX);
                sh.observe(Direction::FromTwin, offset, data, take);
                response.extend_from_slice(data.get(..take).unwrap_or(&[]));
                if take < n {
                    break RelayEnd::Limit {
                        limit: LimitKind::ResponseBytes,
                    };
                }
                if boundary.is_some_and(|b| b.is_complete(&response)) {
                    break RelayEnd::Complete;
                }
            }
            Ok(Err(e)) => {
                break RelayEnd::Error {
                    side: Side::Twin,
                    detail: e.to_string(),
                };
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(100), twin.shutdown()).await;
    drop(twin);
    let total = ctx.env.monotonic().saturating_sub(t0);
    let to_twin = (
        sh.to_twin.bytes.load(Ordering::Relaxed),
        sh.to_twin.chunks.load(Ordering::Relaxed),
    );
    let from_twin = (
        sh.from_twin.bytes.load(Ordering::Relaxed),
        sh.from_twin.chunks.load(Ordering::Relaxed),
    );
    let summary = finish(
        ctx,
        RelayMode::Exchange,
        started_wall,
        t0,
        to_twin,
        from_twin,
        end,
    );
    Ok(ExchangeOutcome {
        response: response.freeze(),
        first_byte_after,
        total,
        summary,
    })
}

/// Connects to `service` on the lease's twin and performs one exchange.
pub async fn exchange_with_lease(
    lease: &TwinLease,
    service: &str,
    request: &[u8],
    ctx: &RelayContext,
    limits: &ExchangeLimits,
    boundary: Option<&dyn ResponseBoundary>,
) -> Result<ExchangeOutcome, RelayError> {
    limits.validate()?;
    let twin = connect_service(
        lease,
        service,
        Duration::from_millis(limits.connect_timeout_ms),
    )
    .await?;
    exchange(twin, request, ctx, limits, boundary).await
}
