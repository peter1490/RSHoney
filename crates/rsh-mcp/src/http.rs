//! The streamable-HTTP transport (MCP `2025-03-26` and later), next to stdio.
//!
//! * **Bound to loopback by default** (`http.listen = "127.0.0.1:8765"`); another address is
//!   refused unless `http.allow_remote = true`. This server speaks plain HTTP: put a TLS
//!   terminator in front of a remote listener.
//! * **Authenticated.** The tools reach the API with the same key, loaded the same way, as over
//!   stdio. Because a socket, unlike stdio, can be reached by any local process, every request
//!   must also carry `Authorization: Bearer <http.token>` (a secret from a variable or an
//!   owner-only file, compared in constant time). A missing or wrong token gets `401` before
//!   the MCP layer sees the request.
//! * **Stateless.** Each POST is served on its own (no `Mcp-Session-Id`, no server-side session
//!   to exhaust); answers are `application/json` unless the handler streams.
//! * **Bounded.** Bodies above `limits.max_message_bytes` get `413`; at most
//!   `http.max_in_flight` requests are handled at once (`503` beyond). The `Host` header must
//!   be an allowed host (DNS-rebinding protection) and a request that carries an `Origin`
//!   header is refused unless that origin is listed in `http.allowed_origins`.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::config::Settings;
use crate::secret::HttpToken;
use crate::server::{McpServer, ServeError};

/// What the HTTP transport needs.
#[derive(Clone, Debug)]
pub struct HttpOptions {
    /// Listen address.
    pub listen: SocketAddr,
    /// Path of the MCP endpoint.
    pub path: String,
    /// Bearer token clients must present.
    pub token: HttpToken,
    /// Accepted `Host` values.
    pub allowed_hosts: Vec<String>,
    /// Accepted `Origin` values (empty: any request carrying `Origin` is refused).
    pub allowed_origins: Vec<String>,
    /// Requests handled at once.
    pub max_in_flight: usize,
    /// Largest request body.
    pub max_message_bytes: usize,
}

impl HttpOptions {
    /// Options from the checked settings and the loaded token.
    pub fn from_settings(settings: &Settings, token: HttpToken) -> Self {
        let h = &settings.config.http;
        let mut hosts = if h.allowed_hosts.is_empty() {
            vec![
                "localhost".to_owned(),
                "127.0.0.1".to_owned(),
                "::1".to_owned(),
            ]
        } else {
            h.allowed_hosts.clone()
        };
        let own = settings.http_listen.ip().to_string();
        if h.allowed_hosts.is_empty()
            && !hosts.contains(&own)
            && !settings.http_listen.ip().is_unspecified()
        {
            hosts.push(own);
        }
        Self {
            listen: settings.http_listen,
            path: h.path.clone(),
            token,
            allowed_hosts: hosts,
            allowed_origins: h.allowed_origins.clone(),
            max_in_flight: h.max_in_flight,
            max_message_bytes: settings.config.limits.max_message_bytes,
        }
    }
}

/// Shared state of the authentication layer.
struct Guard {
    token: HttpToken,
    in_flight: Semaphore,
}

/// Refuses requests without the bearer token, and requests beyond the in-flight limit.
async fn guard(State(g): State<Arc<Guard>>, req: Request, next: Next) -> Response {
    let authorised = req
        .headers()
        .get(header::AUTHORIZATION)
        .is_some_and(|v| g.token.matches_header(v.as_bytes()));
    if !authorised {
        tracing::info!(outcome = "unauthorised", "http request");
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    }
    let Ok(_permit) = g.in_flight.try_acquire() else {
        tracing::info!(outcome = "busy", "http request");
        let mut r = StatusCode::SERVICE_UNAVAILABLE.into_response();
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return r;
    };
    next.run(req).await
}

/// The rmcp transport configuration for `opts`.
fn transport_config(opts: &HttpOptions) -> StreamableHttpServerConfig {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(opts.max_message_bytes.max(1))
        .with_allowed_hosts(opts.allowed_hosts.clone());
    if opts.allowed_origins.is_empty() {
        config.enforce_origin_validation()
    } else {
        config.with_allowed_origins(opts.allowed_origins.clone())
    }
}

/// The HTTP application: the MCP endpoint at `opts.path`, behind the authentication layer.
/// Returns the router and the token that stops the transport's in-flight work.
pub fn router(server: McpServer, opts: &HttpOptions) -> (Router, CancellationToken) {
    let config = transport_config(opts);
    let cancel = config.cancellation_token.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    let state = Arc::new(Guard {
        token: opts.token.clone(),
        in_flight: Semaphore::new(opts.max_in_flight.max(1)),
    });
    let app = Router::new()
        .route_service(&opts.path, service)
        .layer(middleware::from_fn_with_state(state, guard));
    (app, cancel)
}

/// Serves `server` over streamable HTTP on `listener` until `shutdown` completes.
pub async fn serve_http_on(
    server: McpServer,
    listener: TcpListener,
    opts: HttpOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let (app, cancel) = router(server, &opts);
    let local = listener
        .local_addr()
        .map_err(|e| ServeError::Bind(e.kind().to_string()))?;
    tracing::info!(listen = %local, path = %opts.path, "serving over streamable HTTP");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
            cancel.cancel();
        })
        .await;
    result.map_err(|e| ServeError::Task(e.kind().to_string()))
}

/// Binds `opts.listen` and serves `server` over streamable HTTP until `shutdown` completes.
pub async fn serve_http(
    server: McpServer,
    opts: HttpOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let listener = TcpListener::bind(opts.listen)
        .await
        .map_err(|e| ServeError::Bind(e.kind().to_string()))?;
    serve_http_on(server, listener, opts, shutdown).await
}
