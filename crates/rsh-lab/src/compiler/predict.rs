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
use rsh_profile::{ConnectionDisposition, HeadOutcome, Outcome, RequestContext, Runtime};

use crate::capture::model::{BlobRef, ChunkEvent, Dir, OutcomeKind, Party};
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::compiler::request::{asks_before_body, head_view, split_run};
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

/// The interim bytes the engine writes for `req` under `policy` (`interim.expect_continue`),
/// when its conditions hold.
fn engine_interim(policy: &ConnPolicy, req: &rsh_profile::HttpRequestView) -> Option<Vec<u8>> {
    let ip = &policy.interim;
    if ip.expect_continue.is_empty() || !crate::compiler::plan::expects_continue(req) {
        return None;
    }
    if ip.only_with_body
        && req.body_length == 0
        && !req.headers.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case(b"content-length")
                || n.eq_ignore_ascii_case(b"transfer-encoding")
        })
    {
        return None;
    }
    if let Some(min) = ip.min_version {
        let v = &req.version;
        let parsed = (v.len() == 8
            && v.starts_with(b"HTTP/")
            && v[5].is_ascii_digit()
            && v[6] == b'.'
            && v[7].is_ascii_digit())
        .then(|| rsh_http::HttpVersion {
            major: v[5] - b'0',
            minor: v[7] - b'0',
        });
        if parsed.is_none_or(|p| p < min) {
            return None;
        }
    }
    let mut out = Vec::new();
    for i in &ip.expect_continue {
        out.extend_from_slice(&i.payload.to_bytes());
    }
    Some(out)
}

/// The first `recv` step after the step that sent the end of request `e`'s head.
fn interim_step(r: &RunView, e: &crate::compiler::request::ExchangeView) -> Option<usize> {
    let bytes = r.tx.get(e.tx.clone())?;
    let head_len = crate::util::find(bytes, b"\r\n\r\n").map(|i| i.saturating_add(4))?;
    let last = e.tx.start.saturating_add(head_len).saturating_sub(1);
    let sent = r.run.steps.iter().find_map(|s| {
        let [a, b] = s.tx?;
        let (a, b) = (
            usize::try_from(a).unwrap_or(usize::MAX),
            usize::try_from(b).unwrap_or(usize::MAX),
        );
        (a <= last && last < b).then_some(s.index)
    })?;
    r.run
        .steps
        .iter()
        .find(|s| s.kind == "recv" && s.index > sent)
        .map(|s| s.index)
}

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

/// `bytes` (one response) with `edits` applied to its head, as the engine applies
/// `last_request` edits.
fn edited_head(bytes: Vec<u8>, edits: &[rsh_http::HeaderEdit]) -> Vec<u8> {
    if edits.is_empty() {
        return bytes;
    }
    let payload = rsh_http::Payload::Raw {
        segments: vec![rsh_http::Segment::new(bytes.clone())],
    };
    match rsh_http::edit_response_head(&payload, edits) {
        rsh_http::Payload::Raw { segments } => segments
            .iter()
            .flat_map(|s| s.bytes.as_slice().iter().copied())
            .collect(),
        _ => bytes,
    }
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
            created_at: m.created_at.clone(),
            running: m.running.clone(),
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
        let (exchanges, _) = split_run(&r.tx, &r.run, policy);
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
            tls: crate::compiler::plan::tls_of(&r.run),
        };
        let mut per_step: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut end: Option<ConnectionDisposition> = None;
        for (k, e) in exchanges.iter().enumerate() {
            let step = steps_of.get(k).copied().flatten().or(last_recv);
            let t = step.map_or(r.run.started_unix_ms as f64 / 1000.0, |s| {
                r.response_unix(s)
            });
            env.set_unix(t);
            let ctx = RequestContext {
                conn: &conn,
                actor: None,
            };
            // As the engine does: a request that announces a body is checked on its head
            // first; a route compiled `before_body` that the head selects answers it there,
            // any other has its `before: body` interim responses written and reads the body.
            let mut answered_on_head = false;
            let mut on_head: Vec<u8> = Vec::new();
            let outcome = if asks_before_body(&e.view) {
                match runtime.check_head(&head_view(&e.view), &ctx).await {
                    HeadOutcome::Answer(a) => {
                        answered_on_head = true;
                        Outcome::Answer(a.plan)
                    }
                    HeadOutcome::Continue(check) => {
                        for i in check.interim() {
                            on_head.extend_from_slice(&i.message.wire_bytes());
                        }
                        runtime.respond_after_head(&e.view, &ctx, check).await
                    }
                }
            } else {
                runtime.respond(&e.view, &ctx).await
            };
            if let Outcome::Miss(m) = &outcome {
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
            // Interim responses written once the head is read: the profile's, else the
            // engine's own (not when the request was answered on its head).
            let interim = match on_head.is_empty() {
                false => Some(on_head),
                true if answered_on_head => None,
                true => engine_interim(policy, &e.view),
            };
            if let Some(interim) = interim {
                let at = interim_step(r, e).filter(|&s| step.is_none_or(|f| s <= f));
                if let Some(s) = at.or(step) {
                    per_step.entry(s).or_default().extend_from_slice(&interim);
                }
            }
            let mut bytes = plan.wire_bytes();
            // The last exchange `max_requests` allows: the engine edits the head and closes.
            let last_allowed = policy
                .max_requests
                .is_some_and(|m| u64::try_from(k).unwrap_or(u64::MAX).saturating_add(1) >= m);
            if last_allowed {
                bytes = edited_head(bytes, &policy.last_request.edits);
            }
            if let Some(s) = step
                && !bytes.is_empty()
            {
                per_step.entry(s).or_default().extend_from_slice(&bytes);
            }
            if plan.connection != ConnectionDisposition::KeepAlive {
                end = Some(plan.connection);
                break;
            }
            if last_allowed {
                // The compiler derives `last_request.after: None`: close (FIN).
                end = Some(ConnectionDisposition::Close);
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
                // The engine closes (FIN) when the hang ends; a client that gave up earlier
                // sees a timeout.
                if r.run.outcome.kind == OutcomeKind::Fin && r.run.outcome.by == Party::Server {
                    run.outcome.kind = OutcomeKind::Fin;
                    run.outcome.by = Party::Server;
                } else {
                    run.outcome.kind = OutcomeKind::Timeout;
                    run.outcome.by = Party::None;
                }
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
                // A client that half-closed (format 2 `shutdown`) before the server's close:
                // the engine reads the end of stream after its answers and closes.
                let eof_close = r.run.steps.iter().any(|s| s.kind == "shutdown")
                    && crate::compiler::plan::client_ended_first(&r.run).is_some();
                if idle_close || eof_close {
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
