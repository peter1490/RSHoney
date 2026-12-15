//! `rsh-api`: the control-plane API server.
//!
//! This binary wires the in-memory ports: it is for development and demonstrations. Production
//! wiring (PostgreSQL state store, ClickHouse events store, S3 object store, KMS secret box and
//! signer) is the integration crate's job; it builds the same [`rsh_api::ApiBuilder`] with
//! those ports.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rsh_api::auth::fetch::ReqwestFetcher;
use rsh_api::auth::oidc::{OidcConfig, OidcVerifier, parse_role_map};
use rsh_api::{ApiBuilder, ApiConfig};
use rsh_base::{Env, SystemEnv};

/// Command line (every option also reads an environment variable).
#[derive(Parser, Debug)]
#[command(name = "rsh-api", version, about = "RSHoney control-plane API")]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "RSH_API_LISTEN", default_value = "127.0.0.1:8081")]
    listen: SocketAddr,
    /// OIDC issuer URL (https, or http to a loopback host). Without it only API keys work.
    #[arg(long, env = "RSH_OIDC_ISSUER")]
    oidc_issuer: Option<String>,
    /// Audience the API accepts in access tokens.
    #[arg(long, env = "RSH_OIDC_AUDIENCE", default_value = "rsh-api")]
    oidc_audience: String,
    /// Claim holding the groups.
    #[arg(long, env = "RSH_OIDC_GROUPS_CLAIM", default_value = "groups")]
    oidc_groups_claim: String,
    /// Group→role mapping, `group=role,group=role` (default: `rsh-<role>` for every role).
    #[arg(long, env = "RSH_OIDC_ROLE_MAP")]
    oidc_role_map: Option<String>,
    /// Allowed CORS origins, comma-separated (default: none, CORS closed).
    #[arg(long, env = "RSH_API_CORS_ORIGINS", value_delimiter = ',')]
    cors_origins: Vec<String>,
    /// Send `Strict-Transport-Security` (behind a TLS-terminating proxy).
    #[arg(long, env = "RSH_API_HSTS")]
    hsts: bool,
    /// Largest request body, bytes.
    #[arg(long, env = "RSH_API_MAX_BODY_BYTES", default_value_t = 1024 * 1024)]
    max_body_bytes: usize,
    /// Request time limit, seconds.
    #[arg(long, env = "RSH_API_REQUEST_TIMEOUT_SECS", default_value_t = 30)]
    request_timeout_secs: u64,
    /// Log format: `json` or `text`.
    #[arg(long, env = "RSH_LOG_FORMAT", default_value = "json")]
    log_format: String,
}

fn init_logs(format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if format == "text" {
        builder.init();
    } else {
        builder.json().flatten_event(true).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutdown requested");
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = Args::parse();
    init_logs(&args.log_format);
    match run(args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "rsh-api stopped");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let config = ApiConfig {
        cors_origins: args
            .cors_origins
            .into_iter()
            .filter(|o| !o.is_empty())
            .collect(),
        hsts: args.hsts,
        max_body_bytes: args.max_body_bytes,
        request_timeout: Duration::from_secs(args.request_timeout_secs.max(1)),
        ..ApiConfig::default()
    };
    let mut builder = ApiBuilder::new(env.clone(), config.clone());
    match &args.oidc_issuer {
        Some(issuer) => {
            let mut cfg = OidcConfig::new(issuer, &args.oidc_audience);
            cfg.groups_claim = args.oidc_groups_claim.clone();
            if let Some(map) = &args.oidc_role_map {
                cfg.role_map =
                    parse_role_map(map).map_err(|e| format!("RSH_OIDC_ROLE_MAP: {e}"))?;
            }
            let fetcher =
                ReqwestFetcher::new(Duration::from_secs(10)).map_err(|e| e.to_string())?;
            let oidc = Arc::new(OidcVerifier::new(cfg, Arc::new(fetcher), env.clone()));
            if let Err(e) = oidc.refresh().await {
                tracing::warn!(error = %e, "identity provider unreachable at start; readiness reports it until it answers");
            }
            builder = builder.with_oidc(oidc);
        }
        None => {
            tracing::warn!("RSH_OIDC_ISSUER is not set: people cannot sign in, only API keys work")
        }
    }
    tracing::warn!(
        "development wiring: in-memory state, events, objects, audit log and an ephemeral \
         signing key; everything is lost on exit"
    );
    let app = builder.build().map_err(|e| e.0)?;
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", args.listen))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    tracing::info!(listen = %local, "rsh-api listening");
    rsh_api::server::serve(listener, app.router(), &config, shutdown_signal())
        .await
        .map_err(|e| e.to_string())
}
