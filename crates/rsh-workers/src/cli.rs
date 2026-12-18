//! Command line: `run` (default), `--check`, `replay`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::{Parser, Subcommand};
use rsh_base::{Env, SystemEnv};
use tokio_util::sync::CancellationToken;

use crate::app::{self, ReplayArgs, ReplayInput};
use crate::config::{Override, WorkersConfig};
use crate::error::WorkerError;
use crate::registry::Registry;
use crate::stage::Services;

/// RSHoney workers: the data pipeline from the decoys to the security team.
#[derive(Debug, Parser)]
#[command(name = "rsh-workers", version)]
pub struct Cli {
    /// Configuration file (YAML or JSON). Without one, the defaults (in-process bus).
    #[arg(long, short, env = "RSH_WORKERS_CONFIG", global = true)]
    pub config: Option<PathBuf>,
    /// Validate the configuration, the stage plan and every file the stages name, check that
    /// the bus and the store answer (read-only), then exit. Writes nothing.
    #[arg(long)]
    pub check: bool,
    /// With `--check`: do not contact the bus or the store.
    #[arg(long)]
    pub offline: bool,
    /// Development run: allow in-memory sinks, checkpoints and store (same as
    /// `development: true` or `RSH_WORKERS_DEV=1`).
    #[arg(long)]
    pub dev: bool,
    /// Seconds allowed to drain on shutdown.
    #[arg(long, default_value_t = 30)]
    pub drain_secs: u64,
    /// Subcommand (default: run).
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the pipeline (default).
    Run,
    /// Same as `--check`.
    Check,
    /// Re-run a time range through chosen stages into chosen sinks, idempotently.
    Replay(Box<ReplayCmd>),
}

/// `replay` arguments.
#[derive(Debug, clap::Args)]
pub struct ReplayCmd {
    /// Read a JSON-lines file (raw events, or the event store's own lines).
    #[arg(long, conflicts_with_all = ["stream", "consumer"])]
    pub jsonl: Option<PathBuf>,
    /// Read a bus stream: through `--consumer` when given (created for the replay, read to
    /// its end), else through an ephemeral consumer starting at `--from`.
    #[arg(long)]
    pub stream: Option<String>,
    /// The replay consumer (optional with `--stream`).
    #[arg(long, requires = "stream")]
    pub consumer: Option<String>,
    /// Subject patterns the ephemeral replay consumer reads, comma separated (default: all).
    #[arg(
        long,
        value_delimiter = ',',
        requires = "stream",
        conflicts_with = "consumer"
    )]
    pub subjects: Option<Vec<String>>,
    /// Start of the range (RFC 3339, inclusive).
    #[arg(long)]
    pub from: Option<String>,
    /// End of the range (RFC 3339, exclusive).
    #[arg(long)]
    pub to: Option<String>,
    /// Stages to run, comma separated (default: every enabled stage).
    #[arg(long, value_delimiter = ',')]
    pub stages: Option<Vec<String>>,
    /// Write events to this JSON-lines file.
    #[arg(long)]
    pub events_out: Option<PathBuf>,
    /// Write derived records to this JSON-lines file.
    #[arg(long)]
    pub derived_out: Option<PathBuf>,
    /// Also publish derived records with the configured publisher.
    #[arg(long)]
    pub publish: bool,
    /// Compute new idempotency keys instead of reusing those of stored events.
    #[arg(long)]
    pub fresh_keys: bool,
    /// Longest input line, bytes.
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    pub max_line: usize,
}

fn parse_time(s: &Option<String>, what: &str) -> Result<Option<SystemTime>, WorkerError> {
    s.as_deref()
        .map(|t| {
            rsh_core::Timestamp::parse(t)
                .map(|ts| ts.to_system_time())
                .map_err(|_| WorkerError::config(format!("--{what}: not an RFC 3339 time")))
        })
        .transpose()
}

/// Log targets capped whatever the configured level: their trace output carries raw bus
/// frames (the farm's payloads, attacker-controlled and holding clear secrets before the
/// pipeline seals them). `async_nats` traces every received message with its payload.
pub const CAPPED_LOG_TARGETS: &[(&str, &str)] = &[("async_nats", "info")];

/// The log filter of the binary: `RUST_LOG`, else `level`, then the caps of
/// [`CAPPED_LOG_TARGETS`] (which `RUST_LOG` cannot lift).
pub fn log_filter(level: &str) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    let mut filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    for (target, cap) in CAPPED_LOG_TARGETS {
        if let Ok(d) = format!("{target}={cap}").parse() {
            filter = filter.add_directive(d);
        }
    }
    filter
}

fn init_logs(cfg: &WorkersConfig) {
    let filter = log_filter(&cfg.log.level);
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    let _ = if cfg.log.format == "text" {
        builder.try_init()
    } else {
        builder.json().try_init()
    };
}

fn load(cli: &Cli) -> Result<(WorkersConfig, Vec<Override>), WorkerError> {
    let mut cfg = match &cli.config {
        Some(p) => WorkersConfig::load(p)?,
        None => WorkersConfig::default(),
    };
    let overrides = cfg.apply_env(std::env::vars())?;
    Ok((cfg, overrides))
}

async fn shutdown_signal(token: CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    token.cancel();
}

/// Runs the command line `args` (with the program name first).
pub async fn main<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsh-workers: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> Result<(), WorkerError> {
    let (mut cfg, overrides) = load(&cli)?;
    if cli.dev {
        cfg.development = true;
    }
    let env: Arc<dyn Env> = Arc::new(SystemEnv::default());
    let registry = Registry::builtin();
    let check = cli.check || matches!(cli.command, Some(Command::Check));
    if check {
        let report = app::check(&cfg, env.clone(), registry, Services::new(), overrides)?;
        println!("configuration ok");
        println!("stages: {}", report.plan.join(" -> "));
        for o in report.overrides {
            println!("override: {} -> {}", o.var, o.field);
        }
        if cfg.uses_store() {
            // Secrets print as [redacted].
            println!("store: {:?}", cfg.store.connection);
        }
        if let Err(e) = cfg.production_guard() {
            println!("note: {e}");
        }
        if !cli.offline {
            let mut failed = 0usize;
            for r in app::check_reachability(&cfg, env).await {
                println!(
                    "reach: {} {} ({})",
                    r.what,
                    if r.ok { "ok" } else { "FAILED" },
                    r.detail
                );
                if !r.ok {
                    failed += 1;
                }
            }
            if failed > 0 {
                return Err(WorkerError::config(format!(
                    "{failed} backend(s) not usable"
                )));
            }
        }
        return Ok(());
    }
    init_logs(&cfg);
    match cli.command {
        None | Some(Command::Run) | Some(Command::Check) => {
            let token = CancellationToken::new();
            tokio::spawn(shutdown_signal(token.clone()));
            app::run(
                cfg,
                env,
                registry,
                Services::new(),
                token,
                Duration::from_secs(cli.drain_secs),
            )
            .await
        }
        Some(Command::Replay(r)) => {
            let input = match (&r.jsonl, &r.stream, &r.consumer) {
                (Some(p), _, _) => ReplayInput::Jsonl(p.clone()),
                (None, Some(s), Some(c)) => ReplayInput::Bus {
                    stream: s.clone(),
                    consumer: c.clone(),
                },
                (None, Some(s), None) => ReplayInput::BusFrom {
                    stream: s.clone(),
                    filter_subjects: r.subjects.clone().unwrap_or_default(),
                },
                _ => {
                    return Err(WorkerError::config(
                        "replay needs --jsonl FILE or --stream S [--consumer C]",
                    ));
                }
            };
            let args = ReplayArgs {
                input,
                from: parse_time(&r.from, "from")?,
                to: parse_time(&r.to, "to")?,
                stages: r.stages,
                events_out: r.events_out,
                derived_out: r.derived_out,
                publish: r.publish,
                fresh_keys: r.fresh_keys,
                max_line: r.max_line,
            };
            let report = app::replay(cfg, env, registry, Services::new(), args).await?;
            println!(
                "replayed: received {} committed {} quarantined {}",
                report.received, report.committed, report.quarantined
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(b);
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_bus_client_never_logs_frames_even_at_trace() {
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_env_filter(log_filter("trace"))
            .with_writer(move || w.clone())
            .finish();
        tracing::subscriber::with_default(sub, || {
            tracing::trace!(target: "async_nats::connection", op = "MSG payload: hunter2", "read operation completed");
            tracing::info!(target: "async_nats", "connected");
            tracing::trace!(target: "rsh_workers::pipeline", "lane tick");
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("connected"), "{text}");
        assert!(text.contains("lane tick"), "{text}");
    }
}
