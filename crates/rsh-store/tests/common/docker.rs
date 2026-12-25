//! Throwaway containers for the integration tests: named `rsh-store-*`, bound to an ephemeral
//! loopback port, removed on drop (also on panic). Tests skip when Docker is not usable.
#![allow(dead_code)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Images, pinned to the same versions and digests as `deploy/dev/compose.yaml`.
pub const CLICKHOUSE_IMAGE: &str = "clickhouse/clickhouse-server:26.8.65.19-alpine@sha256:50ed04185e5da1dde9199083a0056475842a552b92e877752330858bc7b92600";
pub const POSTGRES_IMAGE: &str =
    "postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58";
pub const RUSTFS_IMAGE: &str =
    "rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";

/// A running container, removed on drop.
pub struct Container {
    pub name: String,
    pub host_port: u16,
    /// Not removed on drop (a container the developer started and passed in).
    pub keep: bool,
}

impl Container {
    /// A container started outside the test (`<name>:<port>`), kept on drop.
    pub fn existing(spec: &str) -> Option<Self> {
        let (name, port) = spec.split_once(':')?;
        Some(Self {
            name: name.to_owned(),
            host_port: port.parse().ok()?,
            keep: true,
        })
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Whether the Docker CLI can reach a daemon.
pub fn docker_available() -> bool {
    Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn image_present(image: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Starts `image` as `rsh-store-<suffix>-<pid>`, publishing `container_port` on an ephemeral
/// loopback port. `None` (with a message) when Docker or the image is unavailable: tests never
/// pull from the internet.
pub fn start(
    suffix: &str,
    image: &str,
    env: &[(&str, &str)],
    extra: &[&str],
    container_port: u16,
    cmd: &[&str],
) -> Option<Container> {
    if std::env::var_os("RSH_STORE_SKIP_DOCKER").is_some() {
        eprintln!("skipping: RSH_STORE_SKIP_DOCKER is set");
        return None;
    }
    if !docker_available() {
        eprintln!("skipping: docker is not available");
        return None;
    }
    if !image_present(image) {
        eprintln!("skipping: image {image} is not present locally (tests do not pull)");
        return None;
    }
    let name = format!("rsh-store-{suffix}-{}", std::process::id());
    let _ = Command::new("docker")
        .args(["rm", "-f", "-v", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let mut args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--rm".into(),
        "--name".into(),
        name.clone(),
        "-p".into(),
        format!("127.0.0.1::{container_port}"),
    ];
    for (k, v) in env {
        args.push("-e".into());
        args.push(format!("{k}={v}"));
    }
    args.extend(extra.iter().map(|s| s.to_string()));
    args.push(image.into());
    args.extend(cmd.iter().map(|s| s.to_string()));
    let mut out = Command::new("docker").args(&args).output().ok()?;
    if !out.status.success()
        && String::from_utf8_lossy(&out.stderr).contains("rlimit")
        && lower_open_files(&mut args, open_files_limit()?)
    {
        // The daemon may not give a container more open files than it has itself (a sandbox
        // with a low limit): ask for no more than this process may have.
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        out = Command::new("docker").args(&args).output().ok()?;
    }
    if !out.status.success() {
        eprintln!(
            "skipping: docker run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    let mut container = Container {
        name: name.clone(),
        host_port: 0,
        keep: false,
    };
    let out = Command::new("docker")
        .args(["port", &name, &format!("{container_port}/tcp")])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let port = text
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .find_map(|p| p.trim().parse::<u16>().ok())?;
    container.host_port = port;
    Some(container)
}

/// The most open files this process may ask for.
fn open_files_limit() -> Option<u64> {
    let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    line.split_whitespace().nth(4)?.parse().ok()
}

/// Lowers every `nofile=soft:hard` of `args` to at most `most`; whether one changed.
fn lower_open_files(args: &mut [String], most: u64) -> bool {
    let mut changed = false;
    for arg in args {
        let Some(values) = arg.strip_prefix("nofile=") else {
            continue;
        };
        let asked = values
            .split(':')
            .filter_map(|v| v.parse::<u64>().ok())
            .max();
        if asked.is_some_and(|a| a > most) {
            *arg = format!("nofile={most}:{most}");
            changed = true;
        }
    }
    changed
}

/// Polls `check` until it succeeds or `timeout` passes.
pub async fn wait_until<F, Fut>(timeout: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

/// Logs of a container (for failure messages).
pub fn logs(c: &Container) -> String {
    Command::new("docker")
        .args(["logs", "--tail", "50", &c.name])
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default()
}
