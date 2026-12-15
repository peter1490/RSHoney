//! `rsh-farm` — thin binary over the library: run a farm node, or check its configuration.
//!
//! Configuration: a YAML file (`--config`, or `RSH_FARM_CONFIG`) plus `RSH_*` environment
//! overrides (see the README). Logs are JSON on stderr; the filter comes from `RUST_LOG`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use rsh_farm::node::{Node, NodeOptions};
use rsh_farm::{FarmError, NodeConfig};

#[derive(Parser, Debug)]
#[command(name = "entrypoint", version, about = "RSHoney farm node")]
struct Cli {
    /// Configuration file.
    #[arg(
        long,
        short,
        env = "RSH_FARM_CONFIG",
        default_value = "/etc/rsh-farm/farm.yaml"
    )]
    config: PathBuf,
    /// Validate the configuration, the desired state and the bundles, print a JSON report
    /// and exit (0 when usable).
    #[arg(long)]
    check: bool,
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .with_writer(std::io::stderr)
        .try_init();
}

fn load(path: &std::path::Path) -> Result<NodeConfig, FarmError> {
    let mut config = NodeConfig::load(path)?;
    let vars = std::env::vars().filter(|(k, _)| k.starts_with("RSH_"));
    for note in config.apply_env(vars)? {
        tracing::info!(%note, "environment");
    }
    Ok(config)
}

async fn run(config: NodeConfig) -> Result<(), FarmError> {
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let mut options = NodeOptions::new(env);
    options.signals = true;
    let node = Node::start(config, options).await?;
    wait_for_stop().await;
    let report = node.shutdown().await;
    tracing::info!(
        drained = report.drained,
        cancelled = report.cancelled,
        "stopped"
    );
    Ok(())
}

#[cfg(unix)]
async fn wait_for_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => tracing::info!("SIGTERM"),
                _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT"),
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_stop() {
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> ExitCode {
    init_logging();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let config = match load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            if cli.check {
                let report = rsh_farm::check::CheckReport {
                    errors: vec![e.to_string()],
                    ..Default::default()
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                tracing::error!(error = %e, "configuration refused");
            }
            return ExitCode::FAILURE;
        }
    };
    if cli.check {
        let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
        let report = runtime.block_on(rsh_farm::check::check(&config, env));
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "node stopped with an error");
            ExitCode::FAILURE
        }
    }
}
