//! `rsh`: the command line of RSHoney (see the crate README).

#![forbid(unsafe_code)]

use std::io::{BufWriter, Write};
use std::process::ExitCode;

use tracing_subscriber::EnvFilter;

/// Logs go to stderr, filtered by `RSH_LOG` (default `warn`). HTTP internals are capped at
/// `info` whatever the filter says, so no transport trace can carry a header.
fn init_logging() {
    let user = std::env::var("RSH_LOG").unwrap_or_else(|_| "warn".to_owned());
    let directives = format!("{user},hyper=info,hyper_util=info,h2=info,reqwest=info,rustls=info");
    let filter = EnvFilter::try_new(&directives).unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .try_init();
}

fn main() -> ExitCode {
    init_logging();
    let env = rsh_cli::Env::from_process();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let mut out = BufWriter::new(std::io::stdout());
    let mut err = std::io::stderr();
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let code = runtime.block_on(rsh_cli::run(
        std::env::args_os(),
        &env,
        rsh_cli::Io {
            out: &mut out,
            err: &mut err,
            input: &mut input,
        },
    ));
    let _ = out.flush();
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
