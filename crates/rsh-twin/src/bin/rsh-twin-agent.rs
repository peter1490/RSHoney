//! The twin agent: the one root process of a Firecracker twin host. See `rsh_twin::agent`.
//!
//! ```text
//! rsh-twin-agent --config /etc/rsh/twin-agent.yaml [--check]
//! ```
//!
//! It listens on one Unix socket, starts only what its own configuration lists, and ends
//! every twin when it is told to stop (SIGTERM, SIGINT). `--check` reads and validates the
//! configuration and its kinds files, makes nothing, and exits.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use rsh_twin::agent::{AgentConfig, LoadedConfig};

const USAGE: &str = "usage: rsh-twin-agent --config <file> [--check]";

struct Args {
    config: PathBuf,
    check: bool,
}

fn arguments(args: &[String]) -> Option<Args> {
    let mut config = None;
    let mut check = false;
    let mut args = args.iter();
    while let Some(name) = args.next() {
        match name.as_str() {
            "--config" => config = Some(PathBuf::from(args.next()?)),
            "--check" => check = true,
            _ => return None,
        }
    }
    Some(Args {
        config: config?,
        check,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = arguments(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        // The journal stamps each line.
        .without_time()
        .init();
    let loaded = match AgentConfig::load(&args.config) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::error!(error = %e, "configuration refused");
            return ExitCode::FAILURE;
        }
    };
    if args.check {
        let kinds: Vec<&str> = loaded.kinds.iter().map(|k| k.kind.as_str()).collect();
        println!(
            "{}: valid ({} slot(s), kinds: {})",
            args.config.display(),
            loaded.slots.len(),
            kinds.join(", ")
        );
        return ExitCode::SUCCESS;
    }
    run(loaded)
}

#[cfg(not(target_os = "linux"))]
fn run(_: LoadedConfig) -> ExitCode {
    tracing::error!("the firecracker driver needs Linux with KVM");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn run(loaded: LoadedConfig) -> ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "no runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(linux::serve(loaded)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "the agent stopped");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;

    use rsh_twin::TwinError;
    use rsh_twin::agent::{LoadedConfig, Server};
    use rsh_twin::driver::firecracker::FirecrackerDriver;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio_util::sync::CancellationToken;

    /// The cgroup of the systemd unit the agent is in, when the unit is at the root of the
    /// hierarchy and keeps its main process in a subgroup (`Delegate=yes`,
    /// `DelegateSubgroup=`, `Slice=-.slice`): the twins' cgroups go beside that subgroup, so
    /// that systemd ends them with the unit.
    fn unit_cgroup(proc_self_cgroup: &str) -> Option<String> {
        let path = proc_self_cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))?;
        let mut parts = path.split('/');
        let (unit, subgroup) = (parts.next()?, parts.next()?);
        (parts.next().is_none() && unit.ends_with(".service") && !subgroup.is_empty())
            .then(|| unit.to_owned())
    }

    pub(super) async fn serve(mut loaded: LoadedConfig) -> Result<(), TwinError> {
        // Before anything is made: a stop asked for while starting is obeyed.
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let stop = CancellationToken::new();
        let stopper = stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            stopper.cancel();
        });
        if let Some(jailer) = &mut loaded.driver.jailer
            && jailer.parent_cgroup.is_none()
            && let Ok(text) = std::fs::read_to_string("/proc/self/cgroup")
            && let Some(unit) = unit_cgroup(&text)
        {
            tracing::info!(cgroup = %unit, "the twins' cgroups go under the unit's");
            jailer.parent_cgroup = Some(unit);
        }
        let driver = Arc::new(FirecrackerDriver::new(loaded.driver)?);
        let server = Server::new(loaded.options, driver, loaded.kinds, loaded.slots)?;
        let removed = server.sweep_leftovers().await?;
        if removed > 0 {
            tracing::warn!(removed, "removed what an earlier run left");
        }
        let listener = server.bind()?;
        tracing::info!("listening");
        server.serve(listener, stop).await
    }

    #[cfg(test)]
    mod tests {
        use super::unit_cgroup;

        #[test]
        fn the_units_cgroup_is_found_only_where_the_twins_may_go() {
            for (text, unit) in [
                (
                    "0::/rsh-twin-agent.service/supervisor\n",
                    Some("rsh-twin-agent.service"),
                ),
                ("0::/system.slice/rsh-twin-agent.service\n", None),
                ("0::/rsh-twin-agent.service\n", None),
                ("0::/user.slice/user-0.slice/session-1.scope\n", None),
                ("1:cpu:/x\n", None),
                ("", None),
            ] {
                assert_eq!(unit_cgroup(text).as_deref(), unit, "{text:?}");
            }
        }
    }
}
