//! In-process replica for `build`: the real `rsh-profile` runtime behind the real `rsh-http`
//! engine, on an ephemeral loopback port, and, with [`ReplicaTls`], a second port where the
//! same engine serves over `rsh-tls` with the persona captured for the product. The lab's
//! capture rig then talks to it exactly as it talked to the reference.
//!
//! The adapter adds no byte: a plan's message is written as one raw segment, and its connection
//! disposition becomes the engine's `After`.
//!
//! Timing: compiled latency samples are the reference's first-byte times as the capture rig saw
//! them over loopback. The replica measures its own floor first ([`Replica::calibrate`]: the
//! overhead above a known padding target, runtime bypassed) and pads every answer to
//! `plan.delay - floor` from the moment the engine hands the request over, so the rig sees the
//! reference's distribution again.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rsh_base::{ConnInfo, Env, Transport};
use rsh_http::{
    After, Anomaly, BodyAction, BodyInfo, ConnPolicy, ExchangeInput, HttpHandler, Interim, Payload,
    RequestHead, Segment, async_trait,
};
use rsh_profile::spec::BodyFate;
use rsh_profile::{
    ConnectionDisposition, HeadCheck, HeadOutcome, InterimResponse, RequestContext, Runtime,
};
use rsh_tls::{AcceptOptions, ServerIdentity, SessionCache, TlsPersona, accept_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::capture::FreshServer;
use crate::compiler::request::{view_of_exchange, view_of_head};
use crate::error::LabError;

/// What the replica does on a miss without a degraded answer.
pub const MISS_AFTER: After = After::Close;

/// The engine's `After` for a runtime disposition.
pub fn after_of(d: ConnectionDisposition) -> After {
    match d {
        ConnectionDisposition::KeepAlive => After::KeepAlive,
        ConnectionDisposition::Close => After::Close,
        ConnectionDisposition::Reset => After::Reset,
        ConnectionDisposition::Hang(d) => After::Hang {
            duration_ms: u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        },
    }
}

/// Whole milliseconds, rounded up (the engine's unit).
fn ceil_ms(d: Duration) -> u64 {
    u64::try_from(d.as_micros().div_ceil(1000)).unwrap_or(u64::MAX)
}

/// The engine's interim writes for the profile's interim responses, each its exact bytes after
/// its pause.
fn interim_writes(interim: &[InterimResponse]) -> Vec<Interim> {
    interim
        .iter()
        .map(|i| Interim {
            delay_ms: ceil_ms(i.delay),
            payload: Payload::Raw {
                segments: vec![Segment::new(i.message.wire_bytes())],
            },
        })
        .collect()
}

/// When the first byte of an answer is due: the first interim response's pause, else the
/// answer's delay.
fn first_write_due(p: &rsh_profile::ResponsePlan) -> Duration {
    p.interim.first().map_or(p.delay, |i| i.delay)
}

/// Converts a runtime plan into an engine plan (no byte added or removed). The caller has
/// already waited [`first_write_due`]; later pauses are the engine's.
pub fn to_http_plan(p: &rsh_profile::ResponsePlan) -> rsh_http::ResponsePlan {
    let bytes = p
        .message
        .as_ref()
        .map(|m| m.wire_bytes())
        .unwrap_or_default();
    let mut interim = interim_writes(&p.interim);
    let rest = match interim.first_mut() {
        Some(first) => {
            first.delay_ms = 0;
            ceil_ms(p.delay_after_interim())
        }
        None => 0,
    };
    rsh_http::ResponsePlan {
        delay_ms: 0,
        interim,
        response: if bytes.is_empty() && rest == 0 {
            Payload::None
        } else {
            Payload::Raw {
                segments: vec![Segment::delayed(rest, bytes)],
            }
        },
        after: after_of(p.connection),
    }
}

/// Most head checks kept between a request's head and its body.
const MAX_PENDING_HEADS: usize = 1024;

/// Last stretch of a padding delay spent yielding instead of sleeping.
pub const SPIN_MARGIN: Duration = Duration::from_millis(3);

/// Waits until `start + target` (yielding for the last [`SPIN_MARGIN`]).
pub async fn pad(start: Instant, target: Duration) {
    let deadline = start + target;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let left = deadline - now;
        // Timer wheels overshoot by a millisecond or more under load: sleep only until
        // `SPIN_MARGIN` before the deadline, then yield until it.
        if left > SPIN_MARGIN * 2 {
            tokio::time::sleep(left - SPIN_MARGIN).await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

/// Fixed reply of the calibration mode.
const CALIBRATION_REPLY: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
/// Padding target of the calibration replies.
pub const CALIBRATION_DELAY: Duration = Duration::from_millis(2);

/// Most connections whose first answer's target delay is kept between two
/// [`Replica::take_delays`].
pub const MAX_DELAY_LOG: usize = 1 << 20;

/// The first answer given on a connection: what the replica aimed for and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstAnswer {
    /// Target delay (µs): the plan's sampled latency.
    pub delay_us: u64,
    /// Padding floor subtracted from that target for this answer (µs): the base floor plus the
    /// correction of the answering route.
    pub floor_us: u64,
    /// Route that answered (`annotations.route_id`).
    pub route: String,
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// Notes `answer` for `peer` unless one is noted already (first answer of a connection) or the
/// log is full.
fn note_first(
    log: &Mutex<HashMap<SocketAddr, FirstAnswer>>,
    peer: SocketAddr,
    answer: FirstAnswer,
) {
    let mut log = log.lock().unwrap_or_else(|e| e.into_inner());
    if log.len() < MAX_DELAY_LOG {
        log.entry(peer).or_insert(answer);
    }
}

/// Most routes with a floor correction of their own.
pub const MAX_ROUTE_FLOORS: usize = 1 << 16;

/// [`HttpHandler`] over a profile [`Runtime`].
pub struct ReplicaHandler {
    runtime: RwLock<Arc<Runtime>>,
    misses: AtomicU64,
    answers: AtomicU64,
    calibrating: AtomicBool,
    floor_us: AtomicU64,
    /// Per-route correction of the floor (µs, signed): the route's timing class costs the
    /// replica more (positive) or less than the base floor.
    route_floors: Mutex<HashMap<String, i64>>,
    /// The first answer on each connection, by client address.
    delays: Mutex<HashMap<SocketAddr, FirstAnswer>>,
    /// Checks of request heads whose body is being read, oldest first.
    heads: Mutex<VecDeque<((SocketAddr, u64), HeadCheck)>>,
}

impl ReplicaHandler {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self {
            runtime: RwLock::new(runtime),
            misses: AtomicU64::new(0),
            answers: AtomicU64::new(0),
            calibrating: AtomicBool::new(false),
            floor_us: AtomicU64::new(0),
            route_floors: Mutex::new(HashMap::new()),
            delays: Mutex::new(HashMap::new()),
            heads: Mutex::new(VecDeque::new()),
        }
    }

    fn runtime(&self) -> Arc<Runtime> {
        self.runtime
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Serves from `runtime` from now on, as a server restarted: what the previous one kept
    /// (sessions, counts, flows, token exchanges, pending heads) is gone.
    pub fn set_runtime(&self, runtime: Arc<Runtime>) {
        *self.runtime.write().unwrap_or_else(|e| e.into_inner()) = runtime;
        self.heads.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn keep_head(&self, key: (SocketAddr, u64), check: HeadCheck) {
        let mut heads = self.heads.lock().unwrap_or_else(|e| e.into_inner());
        heads.retain(|(k, _)| *k != key);
        if heads.len() >= MAX_PENDING_HEADS {
            heads.pop_front();
        }
        heads.push_back((key, check));
    }

    fn take_head(&self, key: (SocketAddr, u64)) -> Option<HeadCheck> {
        let mut heads = self.heads.lock().unwrap_or_else(|e| e.into_inner());
        let at = heads.iter().position(|(k, _)| *k == key)?;
        heads.remove(at).map(|(_, h)| h)
    }

    /// Notes the first answer on `peer`'s connection.
    fn note_delay(&self, peer: SocketAddr, delay: Duration, floor: Duration, route: &str) {
        note_first(
            &self.delays,
            peer,
            FirstAnswer {
                delay_us: micros(delay),
                floor_us: micros(floor),
                route: route.to_owned(),
            },
        );
    }

    /// The noted target delays, emptied.
    pub fn take_delays(&self) -> HashMap<SocketAddr, u64> {
        self.take_first_answers()
            .into_iter()
            .map(|(a, f)| (a, f.delay_us))
            .collect()
    }

    /// The noted first answers, emptied.
    pub fn take_first_answers(&self) -> HashMap<SocketAddr, FirstAnswer> {
        std::mem::take(&mut *self.delays.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Replaces the per-route floor corrections (µs, signed; at most [`MAX_ROUTE_FLOORS`]).
    pub fn set_route_floors(&self, corrections: HashMap<String, i64>) {
        let mut m = self.route_floors.lock().unwrap_or_else(|e| e.into_inner());
        *m = corrections.into_iter().take(MAX_ROUTE_FLOORS).collect();
    }

    /// Floor for an answer of `route`: the base floor plus the route's correction, at least 0.
    pub fn floor_for(&self, route: &str) -> Duration {
        let base = i64::try_from(self.floor_us.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
        let corr = self
            .route_floors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(route)
            .copied()
            .unwrap_or(0);
        Duration::from_micros(u64::try_from(base.saturating_add(corr).max(0)).unwrap_or(0))
    }

    /// (answers, misses) so far.
    pub fn counts(&self) -> (u64, u64) {
        (
            self.answers.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Time subtracted from every plan's delay.
    pub fn floor(&self) -> Duration {
        Duration::from_micros(self.floor_us.load(Ordering::Relaxed))
    }

    pub fn set_floor(&self, d: Duration) {
        self.floor_us.store(
            u64::try_from(d.as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

#[async_trait]
impl HttpHandler for ReplicaHandler {
    async fn respond(&self, conn: &ConnInfo, input: &ExchangeInput) -> rsh_http::ResponsePlan {
        let start = Instant::now();
        if self.calibrating.load(Ordering::Relaxed) {
            pad(start, CALIBRATION_DELAY).await;
            return rsh_http::ResponsePlan::raw(CALIBRATION_REPLY).then(After::Close);
        }
        let view = view_of_exchange(&input.exchange);
        let ctx = RequestContext { conn, actor: None };
        let runtime = self.runtime();
        let out = match self.take_head((conn.peer, input.index)) {
            Some(check) => runtime.respond_after_head(&view, &ctx, check).await,
            None => runtime.respond(&view, &ctx).await,
        };
        if out.is_miss() {
            self.misses.fetch_add(1, Ordering::Relaxed);
        } else {
            self.answers.fetch_add(1, Ordering::Relaxed);
        }
        match out.plan() {
            Some(plan) => {
                let floor = self.floor_for(&plan.annotations.route_id);
                let due = first_write_due(plan);
                self.note_delay(conn.peer, due, floor, &plan.annotations.route_id);
                pad(start, due.saturating_sub(floor)).await;
                to_http_plan(plan)
            }
            None => rsh_http::ResponsePlan::silent(MISS_AFTER),
        }
    }

    /// Routes compiled with `before_body` answer on the head; the body then meets its fate.
    /// Any other request has its `before: body` interim responses written and its body read.
    async fn before_body(
        &self,
        conn: &ConnInfo,
        head: &RequestHead,
        anomalies: &[Anomaly],
        info: &BodyInfo,
    ) -> BodyAction {
        if self.calibrating.load(Ordering::Relaxed) {
            return BodyAction::read();
        }
        let start = Instant::now();
        let view = view_of_head(head, anomalies);
        let ctx = RequestContext { conn, actor: None };
        let early = match self.runtime().check_head(&view, &ctx).await {
            HeadOutcome::Answer(early) => early,
            HeadOutcome::Continue(check) => {
                let interim = interim_writes(check.interim());
                self.keep_head((conn.peer, info.index), check);
                return BodyAction::Read { interim };
            }
        };
        self.answers.fetch_add(1, Ordering::Relaxed);
        let floor = self.floor_for(&early.plan.annotations.route_id);
        let due = first_write_due(&early.plan);
        self.note_delay(conn.peer, due, floor, &early.plan.annotations.route_id);
        pad(start, due.saturating_sub(floor)).await;
        let plan = to_http_plan(&early.plan);
        match early.body {
            BodyFate::Drain => BodyAction::RespondThenDrain { plan },
            BodyFate::Ignore => BodyAction::Respond {
                plan,
                drain_body: false,
            },
        }
    }
}

/// Makes the replica's runtime again for every probe that needs a fresh server.
struct FreshReplica<F> {
    handler: Arc<ReplicaHandler>,
    make: F,
}

impl<F> std::fmt::Debug for FreshReplica<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FreshReplica")
    }
}

impl<F> FreshServer for FreshReplica<F>
where
    F: Fn() -> Result<Runtime, String> + Send + Sync,
{
    fn reset(&self) -> Result<(), LabError> {
        let runtime = (self.make)().map_err(|e| LabError::Invalid(format!("replica: {e}")))?;
        self.handler.set_runtime(Arc::new(runtime));
        Ok(())
    }
}

/// TLS for the replica: the persona captured for the product and its own certificate.
#[derive(Clone, Debug)]
pub struct ReplicaTls {
    pub persona: Arc<TlsPersona>,
    pub identity: Arc<ServerIdentity>,
}

/// Sessions the TLS listener keeps for resumption.
const TLS_SESSIONS: usize = 1024;

/// A running replica.
pub struct Replica {
    addr: SocketAddr,
    tls_addr: Option<SocketAddr>,
    handler: Arc<ReplicaHandler>,
    tasks: Vec<JoinHandle<()>>,
}

impl Replica {
    /// Listening address (127.0.0.1, ephemeral port).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Listening address of the TLS port, when the replica serves TLS.
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls_addr
    }

    /// (answers, misses) so far.
    pub fn counts(&self) -> (u64, u64) {
        self.handler.counts()
    }

    /// What [`crate::capture::CaptureOptions::fresh`] needs to restart this replica: `make`
    /// returns a new runtime of the same bundle.
    pub fn fresh_server<F>(&self, make: F) -> Arc<dyn FreshServer>
    where
        F: Fn() -> Result<Runtime, String> + Send + Sync + 'static,
    {
        Arc::new(FreshReplica {
            handler: self.handler.clone(),
            make,
        })
    }

    /// Measures the replica's first-byte floor over `n` loopback exchanges: a fixed reply padded
    /// to [`CALIBRATION_DELAY`] through the same path as real answers (runtime bypassed). The
    /// floor is the median first-byte time minus that delay: loopback round trip, engine and
    /// padding overshoot together. It is subtracted from every later plan delay.
    pub async fn calibrate(&self, n: usize) -> std::io::Result<Duration> {
        self.handler.calibrating.store(true, Ordering::Relaxed);
        let mut samples = Vec::with_capacity(n);
        let mut result = Ok(());
        for _ in 0..n.max(1) {
            match first_byte(self.addr).await {
                Ok(d) => samples.push(d),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        self.handler.calibrating.store(false, Ordering::Relaxed);
        result?;
        samples.sort_unstable();
        let median = samples.get(samples.len() / 2).copied().unwrap_or_default();
        let floor = median.saturating_sub(CALIBRATION_DELAY);
        self.handler.set_floor(floor);
        Ok(floor)
    }

    /// The padding floor in use.
    pub fn floor(&self) -> Duration {
        self.handler.floor()
    }

    /// Sets the padding floor (measured by the caller through its own client path).
    pub fn set_floor(&self, d: Duration) {
        self.handler.set_floor(d);
    }

    /// Target delays (µs) of the first answer on each connection since the last call, by client
    /// address: with the first-byte time a client measured on that connection, the overhead
    /// the replica actually added to that answer (measured minus target, plus the floor used).
    pub fn take_delays(&self) -> HashMap<SocketAddr, u64> {
        self.handler.take_delays()
    }

    /// The first answer on each connection since the last call (target delay, floor used,
    /// route), by client address.
    pub fn take_first_answers(&self) -> HashMap<SocketAddr, FirstAnswer> {
        self.handler.take_first_answers()
    }

    /// Per-route floor corrections (µs, signed), added to the base floor for that route's
    /// answers: per-class floors (a class whose answers cost the replica more than the base
    /// floor gets a larger one).
    pub fn set_route_floors(&self, corrections: HashMap<String, i64>) {
        self.handler.set_route_floors(corrections);
    }

    /// Calibration mode on or off: while on, every request is answered with a fixed reply
    /// padded to [`CALIBRATION_DELAY`] through the same path as real answers (runtime bypassed),
    /// so a client can measure the floor as it sees it.
    pub fn set_calibrating(&self, on: bool) {
        self.handler.calibrating.store(on, Ordering::Relaxed);
    }

    /// Stops accepting (open connections end with their tasks).
    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// One calibration exchange: time from the end of the write to the first byte read.
async fn first_byte(addr: SocketAddr) -> std::io::Result<Duration> {
    let mut s = TcpStream::connect(addr).await?;
    s.set_nodelay(true)?;
    s.write_all(b"GET / HTTP/1.1\r\nHost: calibration\r\n\r\n")
        .await?;
    let t0 = Instant::now();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "calibration reply"))??;
    let d = t0.elapsed();
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "calibration reply",
        ));
    }
    Ok(d)
}

/// What every connection of a replica is served with.
struct Shared {
    handler: Arc<ReplicaHandler>,
    policy: Arc<ConnPolicy>,
    env: Arc<dyn Env>,
    decoy: String,
    connections: AtomicU64,
}

impl Shared {
    fn conn(&self, peer: SocketAddr, local: SocketAddr) -> ConnInfo {
        let n = self
            .connections
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        ConnInfo {
            peer,
            local,
            transport: Transport::Tcp,
            decoy_id: self.decoy.clone(),
            session_id: format!("replica/{n}"),
            tls: None,
        }
    }

    async fn serve_plain(&self, sock: TcpStream, conn: ConnInfo) {
        let handler = self.handler.clone() as Arc<dyn HttpHandler>;
        if let Ok(served) = rsh_http::serve_connection_with_abort(
            sock,
            conn,
            self.policy.clone(),
            handler,
            self.env.clone(),
        )
        .await
            && let Some(s) = served.reset
        {
            let _ = s.set_zero_linger();
            drop(s);
        }
    }

    /// The handshake, then the same engine. A failed handshake is the persona's business
    /// (`rsh-tls` answers and closes as it was captured to).
    async fn serve_tls(
        &self,
        sock: TcpStream,
        mut conn: ConnInfo,
        tls: &ReplicaTls,
        cache: Arc<SessionCache>,
    ) {
        let mut options = AcceptOptions::new().with_session_cache(cache);
        options.conn = Some(conn.clone());
        let Ok((stream, _)) = accept_with(
            sock,
            &tls.persona,
            &tls.identity,
            self.env.as_ref(),
            &options,
        )
        .await
        else {
            return;
        };
        conn.tls = Some(stream.summary().clone());
        let handler = self.handler.clone() as Arc<dyn HttpHandler>;
        if let Ok(served) = rsh_http::serve_connection_with_abort(
            stream,
            conn,
            self.policy.clone(),
            handler,
            self.env.clone(),
        )
        .await
            && let Some(s) = served.reset
        {
            let _ = s.get_ref().set_zero_linger();
            drop(s);
        }
    }
}

/// Accepts on `listener` until aborted, serving each connection over TLS when `tls` is given.
async fn accept_loop(
    listener: TcpListener,
    addr: SocketAddr,
    shared: Arc<Shared>,
    tls: Option<ReplicaTls>,
) {
    let cache = Arc::new(SessionCache::new(TLS_SESSIONS));
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Out of descriptors or similar: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = sock.set_nodelay(true);
        let local = sock.local_addr().unwrap_or(addr);
        let conn = shared.conn(peer, local);
        let (shared, tls, cache) = (shared.clone(), tls.clone(), cache.clone());
        tokio::spawn(async move {
            match tls {
                Some(tls) => shared.serve_tls(sock, conn, &tls, cache).await,
                None => shared.serve_plain(sock, conn).await,
            }
        });
    }
}

/// Starts a replica on 127.0.0.1:0, and its TLS port when `tls` is given.
pub async fn start(
    runtime: Arc<Runtime>,
    policy: ConnPolicy,
    decoy_id: &str,
    env: Arc<dyn Env>,
    tls: Option<ReplicaTls>,
) -> std::io::Result<Replica> {
    policy
        .validate()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(ReplicaHandler::new(runtime));
    let shared = Arc::new(Shared {
        handler: handler.clone(),
        policy: Arc::new(policy),
        env,
        decoy: decoy_id.to_owned(),
        connections: AtomicU64::new(0),
    });
    let mut tasks = vec![tokio::spawn(accept_loop(
        listener,
        addr,
        shared.clone(),
        None,
    ))];
    let mut tls_addr = None;
    if let Some(tls) = tls {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        tls_addr = Some(addr);
        tasks.push(tokio::spawn(accept_loop(listener, addr, shared, Some(tls))));
    }
    Ok(Replica {
        addr,
        tls_addr,
        handler,
        tasks,
    })
}

/// The bundle's connection policy (`connection_policy` in `profile.yaml`; empty = engine
/// defaults).
pub fn policy_of(bundle: &rsh_profile::Bundle) -> Result<ConnPolicy, String> {
    let v = bundle.connection_policy();
    if v.is_null() || v.as_object().is_some_and(|o| o.is_empty()) {
        return Ok(ConnPolicy::default());
    }
    serde_json::from_value(v.clone()).map_err(|e| format!("connection_policy: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_answer_of_a_connection_is_noted() {
        let log: Mutex<HashMap<SocketAddr, FirstAnswer>> = Mutex::new(HashMap::new());
        let a = SocketAddr::from(([127, 0, 0, 1], 40_000));
        let b = SocketAddr::from(([127, 0, 0, 1], 40_001));
        let ans = |d: u64| FirstAnswer {
            delay_us: d,
            floor_us: 0,
            route: "r".into(),
        };
        note_first(&log, a, ans(700));
        note_first(&log, a, ans(9_000));
        note_first(&log, b, ans(650));
        let l = log.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(l.get(&a).map(|f| f.delay_us), Some(700));
        assert_eq!(l.get(&b).map(|f| f.delay_us), Some(650));
        assert_eq!(l.len(), 2);
    }
}
