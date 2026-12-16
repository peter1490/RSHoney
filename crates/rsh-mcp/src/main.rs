//! `rsh-mcp`: the read-only MCP server, over stdio.
//!
//! ```text
//! rsh-mcp [--config FILE] [--check]
//! ```
//!
//! The API key is read from the variable named in the configuration (default
//! `RSH_MCP_API_KEY`) or from a file (`api.key = { file = "…" }` or `RSH_MCP_API_KEY_FILE`); it
//! is never accepted on the command line. Standard output carries the protocol; logs go to
//! standard error (`RSH_MCP_LOG`, default `info,rmcp=warn`; `RSH_LOG_FORMAT=json` for JSON).
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use rsh_base::{Env, SystemEnv};
use rsh_mcp::{ApiClient, ApiKey, Config, McpServer, ProcessEnv, SearchParams, Tools, serve_stdio};
use tracing_subscriber::EnvFilter;

/// Read-only MCP server over the RSHoney API's assist operations.
#[derive(Debug, Parser)]
#[command(name = "rsh-mcp", version, about)]
struct Args {
    /// Configuration file (TOML).
    #[arg(long, env = "RSH_MCP_CONFIG")]
    config: Option<PathBuf>,
    /// Validate the configuration and the API (reachability, key, permission), then exit.
    #[arg(long)]
    check: bool,
}

fn init_logging() {
    let filter =
        EnvFilter::try_from_env("RSH_MCP_LOG").unwrap_or_else(|_| EnvFilter::new("info,rmcp=warn"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    let json = std::env::var("RSH_LOG_FORMAT").is_ok_and(|v| v == "json");
    let _ = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
}

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    let args = Args::parse();
    let settings = match Config::load(args.config.as_deref(), &ProcessEnv) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rsh-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    let key = match ApiKey::load(&settings.config.api.key, &ProcessEnv) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("rsh-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    if !key.is_api_key() {
        tracing::warn!("the credential is not an `rshk_` API key; an access token expires");
    }
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let client = match ApiClient::new(&settings, key, env.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rsh-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    if args.check {
        return check(&settings, &client, env.as_ref()).await;
    }
    let max = settings.config.limits.max_message_bytes;
    let enabled: Vec<&str> = settings
        .config
        .tools
        .enabled
        .iter()
        .map(|t| t.as_str())
        .collect();
    tracing::info!(tools = ?enabled, "serving over stdio");
    let server = McpServer::new(Tools::new(client, settings, env));
    match serve_stdio(server, max).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "server stopped");
            ExitCode::FAILURE
        }
    }
}

/// `--check`: one `assistSearchSessions` request with `limit=1` proves reachability, TLS, the
/// key and the `data.read` permission. Nothing else is requested.
async fn check(settings: &rsh_mcp::Settings, client: &ApiClient, env: &dyn Env) -> ExitCode {
    println!("configuration: ok");
    println!(
        "tools enabled: {}",
        settings
            .config
            .tools
            .enabled
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let l = &settings.config.limits;
    let window =
        rsh_mcp::time_range::resolve(None, None, env.now(), l.default_window(), l.max_window())
            .ok();
    let probe = client
        .search_sessions(SearchParams {
            limit: 1,
            window,
            ..SearchParams::default()
        })
        .await;
    match probe {
        Ok(_) => {
            println!("api: ok (assistSearchSessions answered; key accepted with data.read)");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "api: failed: {}{}",
                e.code,
                e.status.map(|s| format!(" (HTTP {s})")).unwrap_or_default()
            );
            ExitCode::from(1)
        }
    }
}
