//! Operations endpoint: `/metrics` (Prometheus text), `/healthz`, `/readyz`, `/status`.
//!
//! Loopback by default ([`crate::config::OpsConfig`]). Nothing served here carries event
//! content, secrets or configuration values: only counters, gauges, histograms, stage and
//! sink names, and bounded label values (producers, kinds).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use parking_lot::RwLock;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// A function rendering extra Prometheus text appended to `/metrics`.
pub type MetricsFn = Arc<dyn Fn() -> String + Send + Sync>;

use crate::config::OpsConfig;
use crate::error::WorkerError;
use crate::metrics::Metrics;
use crate::pipeline::HealthProbe;

/// What the endpoint reads.
#[derive(Clone)]
pub struct OpsState {
    metrics: Arc<Metrics>,
    probe: Arc<RwLock<Option<HealthProbe>>>,
    extra: Arc<RwLock<Vec<MetricsFn>>>,
}

impl std::fmt::Debug for OpsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpsState").finish_non_exhaustive()
    }
}

impl OpsState {
    /// Serves `metrics`; not ready until [`OpsState::set_probe`].
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            metrics,
            probe: Arc::new(RwLock::new(None)),
            extra: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Attaches the running pipeline's health.
    pub fn set_probe(&self, probe: HealthProbe) {
        *self.probe.write() = Some(probe);
    }

    /// Adds a renderer of more Prometheus text (bus telemetry, enrichment providers).
    pub fn add_metrics(&self, f: MetricsFn) {
        self.extra.write().push(f);
    }

    fn live(&self) -> bool {
        self.probe.read().as_ref().is_none_or(HealthProbe::live)
    }

    fn ready(&self) -> bool {
        self.probe.read().as_ref().is_some_and(HealthProbe::ready)
    }
}

/// Binds the listener, refusing a non-loopback address unless allowed.
pub async fn bind(cfg: &OpsConfig) -> Result<TcpListener, WorkerError> {
    if !cfg.listen.ip().is_loopback() && !cfg.allow_non_loopback {
        return Err(WorkerError::config(format!(
            "ops.listen {} is not loopback",
            cfg.listen
        )));
    }
    TcpListener::bind(cfg.listen).await.map_err(WorkerError::Io)
}

/// The router.
pub fn router(state: OpsState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/status", get(status))
        .with_state(state)
}

/// Serves until `cancel`; returns the bound address and the task.
pub fn spawn(
    listener: TcpListener,
    state: OpsState,
    cancel: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), WorkerError> {
    let addr = listener.local_addr().map_err(WorkerError::Io)?;
    let app = router(state);
    let h = tokio::spawn(async move {
        let r = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel.cancelled().await })
            .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "ops endpoint stopped");
        }
    });
    Ok((addr, h))
}

async fn metrics(State(s): State<OpsState>) -> Response {
    let mut body = s.metrics.render();
    for f in s.extra.read().iter() {
        body.push_str(&f());
    }
    let ready = if s.ready() { 1 } else { 0 };
    body.push_str(&format!(
        "# HELP rsh_workers_ready Readiness (1 ready).\n# TYPE rsh_workers_ready gauge\nrsh_workers_ready {ready}\n"
    ));
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn healthz(State(s): State<OpsState>) -> Response {
    if s.live() {
        (StatusCode::OK, "ok\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "failed\n").into_response()
    }
}

async fn readyz(State(s): State<OpsState>) -> Response {
    if s.ready() {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n").into_response()
    }
}

async fn status(State(s): State<OpsState>) -> Response {
    let report = s.metrics.status();
    match serde_json::to_vec(&report) {
        Ok(b) => ([(header::CONTENT_TYPE, "application/json")], b).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
