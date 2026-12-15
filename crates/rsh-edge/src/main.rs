//! `rsh-edge` — thin binary over the library: run the sensor, check a configuration,
//! generate keys.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "rsh-edge", version, about = "RSHoney edge sensor")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the sensor (Linux only).
    Run {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Validate a configuration file and print the effective configuration as JSON.
    CheckConfig {
        #[arg(long, short)]
        config: PathBuf,
    },
    /// Generate a WireGuard private key into a new file (mode 0600) and print its public key.
    Genkey { path: PathBuf },
    /// Print the public key of a private key file.
    Pubkey { path: PathBuf },
    /// Test-only subcommands (Docker integration test).
    #[cfg(all(target_os = "linux", feature = "test-tools"))]
    #[command(subcommand)]
    Test(rsh_edge::linux::testtools::TestCmd),
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("RSH_EDGE_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() -> ExitCode {
    init_logging();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { config } => run(config),
        Cmd::CheckConfig { config } => match rsh_edge::SensorConfig::load(&config) {
            Ok(cfg) => {
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        Cmd::Genkey { path } => {
            let env = rsh_base::SystemEnv::new();
            let key = rsh_edge::keys::PrivateKey::generate(&env);
            match rsh_edge::keys::write_private_key(&path, &key) {
                Ok(()) => {
                    println!("{}", key.public_key());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{}: {e}", path.display());
                    ExitCode::FAILURE
                }
            }
        }
        Cmd::Pubkey { path } => match rsh_edge::keys::load_private_key(&path) {
            Ok(k) => {
                println!("{}", k.public_key());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(all(target_os = "linux", feature = "test-tools"))]
        Cmd::Test(cmd) => rsh_edge::linux::testtools::main(cmd),
    }
}

#[cfg(target_os = "linux")]
fn run(config: PathBuf) -> ExitCode {
    match rsh_edge::linux::runtime::run_sensor(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsh-edge: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run(config: PathBuf) -> ExitCode {
    let _ = config;
    eprintln!("rsh-edge: the sensor runtime requires Linux (AF_PACKET, nftables)");
    ExitCode::FAILURE
}
