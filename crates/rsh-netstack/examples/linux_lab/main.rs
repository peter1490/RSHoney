//! Lab harness: the userspace stack against the real Linux TCP/IP stack over TUN devices.
//!
//! It runs inside a throwaway container with its own network namespace (`CAP_NET_ADMIN`,
//! `CAP_NET_RAW`, `/dev/net/tun`), started by `tests/linux_stack.rs`. It refuses to run
//! anywhere else, because it configures network interfaces.
//!
//! Every scenario gets its own TUN interface and its own pair of addresses. The Linux side is
//! driven through ordinary sockets (and `ping`), so what it accepts, retransmits, discards and
//! counts is the kernel's own behaviour. A tap between the device and the stack records every
//! packet, drops or delays chosen ones, and injects crafted ones towards either side.

#[cfg(target_os = "linux")]
mod scan;
#[cfg(target_os = "linux")]
mod scenarios;
#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    if std::env::var_os("RSH_NETLAB").is_none() || !std::path::Path::new("/.dockerenv").exists() {
        eprintln!("linux_lab runs only inside the lab container (see tests/linux_stack.rs)");
        std::process::exit(2);
    }
    let filter = std::env::args().nth(1);
    // `scan` runs the OS-detection tools; anything else filters the interoperability runs.
    let failures = match filter.as_deref() {
        Some("scan") => scan::run_all().await,
        other => scenarios::run_all(other).await,
    };
    if failures > 0 {
        println!("FAILED {failures} scenario(s)");
        std::process::exit(1);
    }
    println!("ALL SCENARIOS PASSED");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux_lab runs on Linux only");
}
