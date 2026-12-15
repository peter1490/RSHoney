//! In-memory replay of reference runs through the real runtime: every request of a reference
//! run (exact bytes, parsed by the real `rsh-http` parser) is answered by `Runtime::respond`
//! with the clock set to the reference response time. The answers form a synthetic candidate
//! capture the differ compares with the reference analysis.
//!
//! This validates generalisation proposals (hold-out) and every compile (self-check) without a
//! socket. `build` then repeats the comparison over real TCP.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{ConnInfo, Env, Transport};
use rsh_http::ConnPolicy;
use rsh_profile::{ConnectionDisposition, RequestContext, Runtime};

use crate::capture::model::{BlobRef, ChunkEvent, Dir, OutcomeKind, Party};
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::compiler::request::{send_bounds, split_exchanges};
use crate::target::TargetDef;
use crate::util::sha256_hex;

/// An [`Env`] whose wall clock is set explicitly; monotonic time and randomness come from the
/// wrapped environment.
pub struct ClockEnv {
    now_ms: AtomicI64,
    inner: Arc<dyn Env>,
}

impl ClockEnv {
    /// Wraps `inner`; the clock starts at the inner clock.
    pub fn new(inner: Arc<dyn Env>) -> Self {
        let ms = inner
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Self {
            now_ms: AtomicI64::new(ms),
            inner,
        }
    }

    /// Sets the wall clock (Unix seconds).
    pub fn set_unix(&self, t: f64) {
        let ms = if t.is_finite() {
            (t * 1000.0).clamp(0.0, 1e15) as i64
        } else {
            0
        };
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Env for ClockEnv {
    fn now(&self) -> SystemTime {
        let ms = self.now_ms.load(Ordering::SeqCst).max(0).unsigned_abs();
        UNIX_EPOCH + Duration::from_millis(ms)
    }
    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.inner.fill_random(buf);
    }
}

/// Recv step of every exchange's response, per probe (`None`: no response expected).
pub type Layout = HashMap<String, Vec<Option<usize>>>;

/// A request the runtime did not answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredictedMiss {
    pub run: String,
    pub probe: String,
    pub exchange: usize,
    pub reason: String,
}

/// The synthetic candidate capture.
#[derive(Clone, Debug, Default)]
pub struct Prediction {
    pub captures: Captures,
    pub misses: Vec<PredictedMiss>,
}

fn addr(s: Option<&str>, default: SocketAddr) -> SocketAddr {
    s.and_then(|a| a.parse().ok()).unwrap_or(default)
}

/// Replays the runs of `caps` whose probe is in `probes` (all probes of `layout` when `None`).
pub async fn predict(
    runtime: &Runtime,
    env: &ClockEnv,
    caps: &Captures,
    layout: &Layout,
    probes: Option<&HashSet<String>>,
    cand_target: &Arc<TargetDef>,
    policy: &ConnPolicy,
) -> Prediction {
    let mut out = Prediction::default();
    out.captures.meta = caps
        .meta
        .iter()
        .map(|m| CaptureMeta {
            dir: m.dir.clone(),
            probes: m.probes.clone(),
            id: format!("predict-{}", m.id),
            condition: m.condition.clone(),
            target: cand_target.clone(),
            corpus: m.corpus.clone(),
        })
        .collect();
    let mut runs: Vec<&RunView> = caps.runs.iter().collect();
    runs.sort_by_key(|r| (r.capture, r.run.seq));
    for r in runs {
        let probe = &r.run.probe;
        if probes.is_some_and(|p| !p.contains(probe)) {
            continue;
        }
        let Some(steps_of) = layout.get(probe) else {
            continue;
        };
        let recv_steps: Vec<usize> = r
            .run
            .steps
            .iter()
            .filter(|s| s.kind == "recv")
            .map(|s| s.index)
            .collect();
        let last_recv = recv_steps.last().copied();
        let (exchanges, _) = split_exchanges(&r.tx, &send_bounds(&r.run), policy);
        let conn = ConnInfo {
            peer: addr(
                r.run.client.as_deref(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 40_000),
            ),
            local: addr(
                r.run.target.addr.as_deref(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), r.run.target.port),
            ),
            transport: Transport::Tcp,
            decoy_id: "rsh-lab-predict".into(),
            session_id: format!("predict/{}", r.run.run),
            tls: None,
        };
        let mut per_step: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut end: Option<ConnectionDisposition> = None;
        for (k, e) in exchanges.iter().enumerate() {
            let step = steps_of.get(k).copied().flatten().or(last_recv);
            let t = step.map_or(r.run.started_unix_ms as f64 / 1000.0, |s| {
                r.response_unix(s)
            });
            env.set_unix(t);
            let outcome = runtime
                .respond(
                    &e.view,
                    &RequestContext {
                        conn: &conn,
                        actor: None,
                    },
                )
                .await;
            if let rsh_profile::Outcome::Miss(m) = &outcome {
                out.misses.push(PredictedMiss {
                    run: r.run.run.clone(),
                    probe: probe.clone(),
                    exchange: k,
                    reason: format!("{:?}", m.reason),
                });
            }
            let Some(plan) = outcome.plan() else {
                end = Some(ConnectionDisposition::Close);
                break;
            };
            let bytes = plan.wire_bytes();
            if let Some(s) = step
                && !bytes.is_empty()
            {
                per_step.entry(s).or_default().extend_from_slice(&bytes);
            }
            if plan.connection != ConnectionDisposition::KeepAlive {
                end = Some(plan.connection);
                break;
            }
        }
        // Assemble the synthetic run.
        let mut rx = Vec::new();
        let mut run = r.run.clone();
        let mut events: Vec<ChunkEvent> = r
            .run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx)
            .copied()
            .collect();
        for s in run.steps.iter_mut().filter(|s| s.kind == "recv") {
            let start = rx.len();
            if let Some(b) = per_step.get(&s.index) {
                rx.extend_from_slice(b);
            }
            let range: Range<usize> = start..rx.len();
            s.rx = Some([start as u64, rx.len() as u64]);
            s.response_us = None;
            if !range.is_empty() {
                let ref_range = r.step_rx_range(s.index);
                let t_us = r
                    .run
                    .events
                    .iter()
                    .find(|e| {
                        e.dir == Dir::Rx && e.off.saturating_add(e.len) > ref_range.start as u64
                    })
                    .map_or(s.t_start_us, |e| e.t_us);
                events.push(ChunkEvent {
                    t_us,
                    dir: Dir::Rx,
                    off: range.start as u64,
                    len: range.len() as u64,
                });
            }
        }
        events.sort_by_key(|e| e.t_us);
        run.events = events;
        run.rx = BlobRef {
            sha256: sha256_hex(&rx),
            len: rx.len() as u64,
        };
        run.wire = None;
        match end {
            Some(ConnectionDisposition::Close) => {
                run.outcome.kind = OutcomeKind::Fin;
                run.outcome.by = Party::Server;
            }
            Some(ConnectionDisposition::Reset) => {
                run.outcome.kind = OutcomeKind::Rst;
                run.outcome.by = Party::Server;
            }
            Some(ConnectionDisposition::Hang(_)) => {
                run.outcome.kind = OutcomeKind::Timeout;
                run.outcome.by = Party::None;
            }
            Some(ConnectionDisposition::KeepAlive) | None => {
                // The engine closes an idle kept-alive connection after the policy's timeout;
                // the reference run shows whether the client was still waiting by then.
                let idle_close = policy
                    .timeouts
                    .keepalive_idle
                    .as_ref()
                    .zip(crate::compiler::plan::idle_gap_us(&r.run))
                    .is_some_and(|(rule, gap)| gap >= rule.after_ms.saturating_mul(1000));
                if idle_close {
                    run.outcome.kind = OutcomeKind::Fin;
                    run.outcome.by = Party::Server;
                } else if r.run.outcome.by == Party::Server {
                    run.outcome.kind = OutcomeKind::Open;
                    run.outcome.by = Party::None;
                }
            }
        }
        out.captures.runs.push(RunView {
            capture: r.capture,
            run,
            tx: r.tx.clone(),
            rx,
        });
    }
    out
}
