//! Operations endpoint: `/metrics` (Prometheus text), `/healthz` and `/readyz`, on a
//! listener of its own (loopback by default; see `ops.listen`).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::error::FarmError;

/// What the endpoint reports. Implemented by the node.
pub trait OpsSource: Send + Sync + 'static {
    /// The metrics page.
    fn metrics_text(&self) -> String;
    /// `Ok` when the node serves its desired state, else why not.
    fn readiness(&self) -> Result<(), String>;
}

async fn metrics(source: Arc<dyn OpsSource>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        source.metrics_text(),
    )
}

async fn ready(source: Arc<dyn OpsSource>) -> impl IntoResponse {
    match source.readiness() {
        Ok(()) => (StatusCode::OK, "ready\n".to_owned()),
        Err(why) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("not ready: {why}\n"),
        ),
    }
}

/// The router.
pub fn router(source: Arc<dyn OpsSource>) -> Router {
    let m = source.clone();
    let r = source;
    Router::new()
        .route("/metrics", get(move || metrics(m.clone())))
        .route("/healthz", get(|| async { (StatusCode::OK, "ok\n") }))
        .route("/readyz", get(move || ready(r.clone())))
}

/// Binds `addr` and serves until `stop` fires. Returns the bound address.
pub async fn serve(
    addr: SocketAddr,
    source: Arc<dyn OpsSource>,
    stop: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), FarmError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| FarmError::Config(format!("ops listener {addr}: {e}")))?;
    let bound = listener
        .local_addr()
        .map_err(|e| FarmError::Config(format!("ops listener {addr}: {e}")))?;
    let app = router(source);
    let task = tokio::spawn(async move {
        let r = axum::serve(listener, app)
            .with_graceful_shutdown(async move { stop.cancelled().await })
            .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "ops endpoint stopped");
        }
    });
    Ok((bound, task))
}
