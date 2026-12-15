//! `rsh-workers` binary: see [`rsh_workers::cli`].

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(rsh_workers::cli::main(std::env::args_os())),
        Err(e) => {
            eprintln!("rsh-workers: cannot start the runtime: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
