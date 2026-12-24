//! The stack against the real Linux TCP/IP stack.
//!
//! Builds `examples/linux_lab` as a static binary and runs it in one throwaway container
//! (`rsh-netstack-lab-<pid>`, `alpine:3`) that has its own network namespace
//! (`--network none`), `CAP_NET_ADMIN`, `CAP_NET_RAW` and `/dev/net/tun`. Nothing on the
//! host is configured. The test skips when Docker, the image, the TUN device, IPv6 in the
//! kernel or the static C library is missing, and never pulls.
//!
//! `RSH_NETLAB_ONLY=<substring>` runs only the scenarios whose name contains it.
//!
//! A second test points real `nmap -O` and `p0f` at the stack and compares their reading with
//! `osprobe`. It needs the image `rsh-netstack-scan:lab`, built by hand from
//! `scripts/scan.Dockerfile`.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;

const IMAGE: &str = "alpine:3";
const SCAN_IMAGE: &str = "rsh-netstack-scan:lab";

fn succeeds(cmd: &mut Command) -> bool {
    cmd.output().is_ok_and(|o| o.status.success())
}

fn missing_prerequisite(image: &str) -> Option<&'static str> {
    if !Path::new("/dev/net/tun").exists() {
        return Some("no /dev/net/tun");
    }
    // The container cannot be given IPv6 sysctls the kernel does not have.
    if !Path::new("/proc/sys/net/ipv6").exists() {
        return Some("the kernel has no IPv6");
    }
    if !succeeds(Command::new("docker").args(["image", "inspect", image])) {
        return Some("Docker or the image is not available");
    }
    let libc = Command::new("cc").arg("-print-file-name=libc.a").output();
    if !libc.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim().starts_with('/')) {
        return Some("no static C library to link the harness with");
    }
    None
}

/// Builds the harness so that it runs in any Linux container of this architecture.
fn build() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| manifest.join("../../target"), PathBuf::from)
        .join("netlab");
    let triple = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
    // Run outside cargo, a rustup proxy obeys whichever rust-toolchain.toml lies above the
    // directory it is started in (a dependency's, when cargo starts rustc) and may download
    // that toolchain. The nested build therefore names the compiler and the toolchain this
    // test was built with.
    let cargo = PathBuf::from(env!("CARGO"));
    let rustc = cargo.with_file_name("rustc");
    let toolchain = cargo
        .parent()
        .and_then(Path::parent)
        .filter(|t| t.parent().is_some_and(|d| d.ends_with("toolchains")))
        .and_then(Path::file_name);
    let mut command = Command::new(&cargo);
    if rustc.is_file() {
        command.env("RUSTC", rustc);
    }
    if let Some(name) = toolchain {
        command.env("RUSTUP_TOOLCHAIN", name);
    }
    let out = command
        .current_dir(&manifest)
        .args(["build", "-j", "2", "--example", "linux_lab", "--target"])
        .arg(&triple)
        .env("CARGO_TARGET_DIR", &target_root)
        .env("RUSTFLAGS", "-C target-feature=+crt-static")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "building the harness failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Only the directory holding the binary is mounted.
    let dir = target_root.join("mount");
    std::fs::create_dir_all(&dir).expect("mount directory");
    std::fs::copy(
        target_root.join(triple).join("debug/examples/linux_lab"),
        dir.join("linux_lab"),
    )
    .expect("copy the harness");
    std::fs::canonicalize(dir).expect("mount path")
}

/// Runs the harness with `argument` in a throwaway container of `image` and requires that
/// everything it ran passed.
fn run_lab(image: &str, argument: Option<&str>) {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let dir = BUILT.get_or_init(build);
    let kind = argument.map_or("lab", |a| if a == "scan" { "scan" } else { "lab" });
    let name = format!("rsh-netstack-{kind}-{}", std::process::id());
    let mut run = Command::new("docker");
    run.args(["run", "--rm", "--pull", "never", "--name", &name])
        .args(["--network", "none", "--memory", "512m", "--cpus", "4"])
        .args(["--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW"])
        .args(["--device", "/dev/net/tun"])
        // IPv6 on the lab interfaces; TCP Fast Open clients that send data without a cookie.
        .args(["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"])
        .args(["--sysctl", "net.ipv6.conf.default.disable_ipv6=0"])
        .args(["--sysctl", "net.ipv4.tcp_fastopen=5"])
        .args(["-e", "RSH_NETLAB=1"])
        .arg("-v")
        .arg(format!("{}:/lab:ro", dir.display()))
        .args([image, "timeout", "240", "/lab/linux_lab"]);
    if let Some(argument) = argument {
        run.arg(argument);
    }
    let out = run.output().expect("docker runs");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{report}");
    // `--rm` removes the container; this only matters if the client died first.
    let _ = Command::new("docker").args(["rm", "-f", &name]).output();
    assert!(
        out.status.success() && report.contains("ALL SCENARIOS PASSED"),
        "scenarios failed:\n{report}"
    );
}

/// One container at a time.
static CONTAINER: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn the_stack_interoperates_with_the_linux_kernel() {
    if let Some(why) = missing_prerequisite(IMAGE) {
        eprintln!("linux_stack SKIPPED: {why}");
        return;
    }
    let _one = CONTAINER.lock().unwrap_or_else(|e| e.into_inner());
    let only = std::env::var("RSH_NETLAB_ONLY").ok();
    run_lab(IMAGE, only.as_deref());
}

#[test]
fn nmap_and_p0f_read_the_stack_as_osprobe_does() {
    if let Some(why) = missing_prerequisite(SCAN_IMAGE) {
        eprintln!("OS-detection run SKIPPED: {why}");
        return;
    }
    let _one = CONTAINER.lock().unwrap_or_else(|e| e.into_inner());
    run_lab(SCAN_IMAGE, Some("scan"));
}
