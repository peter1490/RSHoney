//! The observation procedure for a TCP/IP persona: the listener, the prober, and the server
//! that puts this crate's stack in the listener's place.
//!
//! `scripts/tcpip-observe.sh` runs `target` and `probe` in two containers on an internal Docker
//! network; `scripts/tcpip-check.sh` runs `serve` and the same `probe` over a TUN device. It
//! sends raw frames and listens on well-known ports, so it refuses to run outside a container.
//!
//! ```text
//! tcpip_lab target
//! tcpip_lab sysctls
//! tcpip_lab probe --iface eth0 --target4 A --target6 B --spoof4 C --spoof6 D
//!                 [--raw] [--variant default|cookies|keepalive] [--only PREFIX]... --out FILE
//! tcpip_lab serve --persona FILE --device rsh0 --target4 A --target6 B [--variant V]
//! tcpip_lab merge --out FILE [--tool NAME=FILE]... [--sysctls FILE] BASE [MORE]...
//! tcpip_lab compile --observation FILE --out DIR --name NAME
//! tcpip_lab compare --reference FILE --observed FILE --out FILE
//! ```

#[cfg(target_os = "linux")]
mod edge;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod more;
#[cfg(target_os = "linux")]
mod peer;
#[cfg(target_os = "linux")]
mod report;
#[cfg(target_os = "linux")]
mod scenarios;
#[cfg(target_os = "linux")]
mod serve;
#[cfg(target_os = "linux")]
mod target;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tcpip_lab: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("tcpip_lab runs on Linux only");
}

#[cfg(target_os = "linux")]
fn run(args: &[String]) -> Result<(), String> {
    let mode = args.first().map(String::as_str).unwrap_or("");
    let flags = report::Flags::parse(args.get(1..).unwrap_or(&[]));
    // Docker, or the QEMU guest (scripts/vm-init.sh).
    let contained = ["/.dockerenv", "/.rsh-netlab"]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
    match mode {
        "target" | "probe" | "serve" if !contained => {
            Err("this runs only inside a lab container (see scripts/tcpip-observe.sh)".into())
        }
        "target" => target::run().map_err(|e| e.to_string()),
        "sysctls" => report::sysctls(),
        "probe" => report::probe(&flags),
        "serve" => {
            let persona = report::load_persona(flags.need("persona")?)?;
            let target4 = flags.parse_value("target4")?;
            let target6 = flags.parse_value("target6")?;
            let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            runtime
                .block_on(serve::run(
                    persona,
                    flags.get("variant").unwrap_or("default"),
                    flags.get("device").unwrap_or("rsh0"),
                    target4,
                    target6,
                ))
                .map_err(|e| e.to_string())
        }
        "merge" => report::merge(&flags),
        "compile" => report::compile(&flags),
        "compare" => report::compare(&flags),
        _ => Err(format!("unknown mode {mode:?}; see the top of main.rs")),
    }
}
