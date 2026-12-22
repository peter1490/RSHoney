//! The UDP relay of the egress agent; see `rsh_twin::udp_relay`. Started by the Docker driver
//! inside the twin's network namespace:
//!
//! ```text
//! rsh-udp-relay --listen 127.0.0.1:15054 --upstream <gateway>:15002
//! ```
//!
//! Everything it takes is a typed address; nothing comes from the twin.

#![forbid(unsafe_code)]

use std::net::{SocketAddr, SocketAddrV4};
use std::process::ExitCode;

const USAGE: &str = "usage: rsh-udp-relay --listen <ipv4:port> --upstream <ip:port>";

fn arguments(args: &[String]) -> Option<(SocketAddrV4, SocketAddr)> {
    let mut listen = None;
    let mut upstream = None;
    let mut args = args.iter();
    while let Some(name) = args.next() {
        let value = args.next()?;
        match name.as_str() {
            "--listen" => listen = Some(value.parse().ok()?),
            "--upstream" => upstream = Some(value.parse().ok()?),
            _ => return None,
        }
    }
    Some((listen?, upstream?))
}

#[cfg(target_os = "linux")]
fn serve(listen: SocketAddrV4, upstream: SocketAddr) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(rsh_twin::udp_relay::linux::run(
        listen,
        upstream,
        rsh_twin::udp_relay::UdpRelayLimits::default(),
    ))
}

#[cfg(not(target_os = "linux"))]
fn serve(_: SocketAddrV4, _: SocketAddr) -> std::io::Result<()> {
    Err(std::io::Error::other("the relay runs on Linux only"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((listen, upstream)) = arguments(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match serve(listen, upstream) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsh-udp-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_two_typed_addresses_and_nothing_else() {
        let parse = |text: &str| {
            let args: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
            arguments(&args)
        };
        assert_eq!(
            parse("--listen 127.0.0.1:15054 --upstream 10.0.0.1:15002"),
            Some((
                "127.0.0.1:15054".parse().unwrap(),
                "10.0.0.1:15002".parse().unwrap()
            ))
        );
        for bad in [
            "",
            "--listen 127.0.0.1:15054",
            "--listen localhost:1 --upstream 10.0.0.1:1",
            "--listen 127.0.0.1:1 --upstream 10.0.0.1:1 --other x",
            "--listen 127.0.0.1:1 --upstream",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
