//! In-process replica for `build`: the real `rsh-profile` runtime behind the real `rsh-http`
//! engine, on an ephemeral loopback port. The lab's capture rig then talks to it over TCP
//! exactly as it talked to the reference.
//!
//! The adapter adds no byte: a plan's message is written as one raw segment, and its connection
//! disposition becomes the engine's `After`.
//!
//! Timing: compiled latency samples are the reference's first-byte times as the capture rig saw
//! them over loopback. The replica measures its own floor first ([`Replica::calibrate`]: the
//! overhead above a known padding target, runtime bypassed) and pads every answer to
//! `plan.delay - floor` from the moment the engine hands the request over, so the rig sees the
//! reference's distribution again.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rsh_base::{ConnInfo, Env, Transport};
use rsh_http::{
    After, Anomaly, BodyAction, BodyInfo, ConnPolicy, ExchangeInput, HttpHandler, Payload,
    RequestHead, Segment, async_trait,
};
use rsh_profile::spec::BodyFate;
use rsh_profile::{ConnectionDisposition, RequestContext, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::compiler::request::{view_of_exchange, view_of_head};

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

/// Converts a runtime plan into an engine plan (no byte added or removed).
pub fn to_http_plan(p: &rsh_profile::ResponsePlan) -> rsh_http::ResponsePlan {
    let bytes = p.wire_bytes();
    let after = after_of(p.connection);
    rsh_http::ResponsePlan {
        delay_ms: 0,
        interim: Vec::new(),
        response: if bytes.is_empty() {
            Payload::None
        } else {
            Payload::Raw {
                segments: vec![Segment::new(bytes)],
            }
        },
        after,
    }
}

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
    runtime: Arc<Runtime>,
    misses: AtomicU64,
    answers: AtomicU64,
    calibrating: AtomicBool,
    floor_us: AtomicU64,
    /// Per-route correction of the floor (µs, signed): the route's timing class costs the
    /// replica more (positive) or less than the base floor.
    route_floors: Mutex<HashMap<String, i64>>,
    /// The first answer on each connection, by client address.
    delays: Mutex<HashMap<SocketAddr, FirstAnswer>>,
}

impl ReplicaHandler {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self {
            runtime,
            misses: AtomicU64::new(0),
            answers: AtomicU64::new(0),
            calibrating: AtomicBool::new(false),
            floor_us: AtomicU64::new(0),
            route_floors: Mutex::new(HashMap::new()),
            delays: Mutex::new(HashMap::new()),
        }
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
        let out = self.runtime.respond(&view, &ctx).await;
        if out.is_miss() {
            self.misses.fetch_add(1, Ordering::Relaxed);
        } else {
            self.answers.fetch_add(1, Ordering::Relaxed);
        }
        match out.plan() {
            Some(plan) => {
                let floor = self.floor_for(&plan.annotations.route_id);
                self.note_delay(conn.peer, plan.delay, floor, &plan.annotations.route_id);
                pad(start, plan.delay.saturating_sub(floor)).await;
                to_http_plan(plan)
            }
            None => rsh_http::ResponsePlan::silent(MISS_AFTER),
        }
    }

    /// Routes compiled with `before_body` answer on the head; the body then meets its fate.
    async fn before_body(
        &self,
        conn: &ConnInfo,
        head: &RequestHead,
        anomalies: &[Anomaly],
        _info: &BodyInfo,
    ) -> BodyAction {
        if self.calibrating.load(Ordering::Relaxed) {
            return BodyAction::read();
        }
        let start = Instant::now();
        let view = view_of_head(head, anomalies);
        let ctx = RequestContext { conn, actor: None };
        let Some(early) = self.runtime.respond_before_body(&view, &ctx).await else {
            return BodyAction::read();
        };
        self.answers.fetch_add(1, Ordering::Relaxed);
        let floor = self.floor_for(&early.plan.annotations.route_id);
        self.note_delay(
            conn.peer,
            early.plan.delay,
            floor,
            &early.plan.annotations.route_id,
        );
        pad(start, early.plan.delay.saturating_sub(floor)).await;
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

/// A running replica.
pub struct Replica {
    addr: SocketAddr,
    handler: Arc<ReplicaHandler>,
    task: JoinHandle<()>,
}

impl Replica {
    /// Listening address (127.0.0.1, ephemeral port).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// (answers, misses) so far.
    pub fn counts(&self) -> (u64, u64) {
        self.handler.counts()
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
        self.task.abort();
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        self.task.abort();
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

/// Starts a replica on 127.0.0.1:0.
pub async fn start(
    runtime: Arc<Runtime>,
    policy: ConnPolicy,
    decoy_id: &str,
    env: Arc<dyn Env>,
) -> std::io::Result<Replica> {
    policy
        .validate()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    let handler = Arc::new(ReplicaHandler::new(runtime));
    let policy = Arc::new(policy);
    let decoy = decoy_id.to_owned();
    let h = handler.clone();
    let task = tokio::spawn(async move {
        let mut n: u64 = 0;
        loop {
            let (sock, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => {
                    // Out of descriptors or similar: back off instead of spinning.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            n = n.wrapping_add(1);
            let _ = sock.set_nodelay(true);
            let local = sock.local_addr().unwrap_or(addr);
            let conn = ConnInfo {
                peer,
                local,
                transport: Transport::Tcp,
                decoy_id: decoy.clone(),
                session_id: format!("replica/{n}"),
                tls: None,
            };
            let (policy, handler, env) = (
                policy.clone(),
                h.clone() as Arc<dyn HttpHandler>,
                env.clone(),
            );
            tokio::spawn(async move {
                if let Ok(served) =
                    rsh_http::serve_connection_with_abort(sock, conn, policy, handler, env).await
                    && let Some(s) = served.reset
                {
                    let _ = s.set_zero_linger();
                    drop(s);
                }
            });
        }
    });
    Ok(Replica {
        addr,
        handler,
        task,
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
