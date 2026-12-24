//! Adapted from rsh-bus's test harness (names prefixed `rsh-workers`).
//! Tests that start containers hold [`stack_lock`], so that one stack runs at a time.
//! Starts a throw-away NATS server in Docker. Skips (returns `None`) when Docker or the
//! image is not available locally; never pulls from the internet.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Server configuration used by the tests: JetStream, an admin user and a farm user that may
/// only publish to `rsh.farm.>` and receive its own acknowledgements.
pub const NATS_CONF: &str = r#"
port: 4222
jetstream {
  store_dir: "/tmp/js"
  max_memory_store: 64MB
  max_file_store: 256MB
}
accounts {
  RSH: {
    jetstream: enabled
    users: [
      { user: admin, password: adminpw }
      {
        user: farm, password: farmpw,
        permissions: {
          publish: { allow: ["rsh.farm.>"] }
          subscribe: { allow: ["_INBOX_farm.>"] }
        }
      }
    ]
  }
}
"#;

pub struct NatsContainer {
    pub name: String,
    pub port: u16,
}

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn image() -> Option<String> {
    let candidates = [
        std::env::var("RSH_WORKERS_NATS_IMAGE").ok(),
        Some("nats:2.12-alpine".to_owned()),
        Some("nats:alpine".to_owned()),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|img| docker(&["image", "inspect", "--format", "{{.Id}}", img]).is_some())
}

impl NatsContainer {
    /// Starts a server with [`NATS_CONF`] on an ephemeral local port.
    pub async fn start() -> Option<Self> {
        docker(&["info", "--format", "{{.ServerVersion}}"])?;
        let Some(img) = image() else {
            eprintln!(
                "rsh-workers: no local NATS image (nats:2.12-alpine); skipping JetStream tests"
            );
            return None;
        };
        let name = format!(
            "rsh-workers-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let env = format!("NATS_CONF={NATS_CONF}");
        docker(&[
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "--memory",
            "256m",
            "-p",
            "127.0.0.1::4222",
            "-e",
            &env,
            "--entrypoint",
            "sh",
            &img,
            "-c",
            "printf '%s' \"$NATS_CONF\" > /tmp/nats.conf && exec nats-server -c /tmp/nats.conf",
        ])?;
        // From here on, dropping `container` removes it.
        let mut container = NatsContainer { name, port: 0 };
        let mapped = docker(&["port", &container.name, "4222/tcp"])?;
        container.port = mapped
            .lines()
            .next()?
            .rsplit(':')
            .next()?
            .parse::<u16>()
            .ok()?;
        // Wait for the server to accept connections with JetStream ready.
        let url = container.url();
        for _ in 0..100 {
            if let Ok(c) =
                async_nats::ConnectOptions::with_user_and_password("admin".into(), "adminpw".into())
                    .connect(url.as_str())
                    .await
            {
                let js = async_nats::jetstream::new(c);
                if js.query_account().await.is_ok() {
                    return Some(container);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        eprintln!("rsh-workers: NATS container did not become ready");
        None
    }

    pub fn url(&self) -> String {
        format!("nats://127.0.0.1:{}", self.port)
    }
}

impl Drop for NatsContainer {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

// ---------------------------------------------------------------------------------------------
// rsh-store backends (end-to-end test): the dev stack's pinned images, never pulled
// ---------------------------------------------------------------------------------------------

/// Same versions and digests as `deploy/dev/compose.yaml` (and rsh-store's own tests).
pub const CLICKHOUSE_IMAGE: &str = "clickhouse/clickhouse-server:26.8.65.19-alpine@sha256:50ed04185e5da1dde9199083a0056475842a552b92e877752330858bc7b92600";
/// PostgreSQL.
pub const POSTGRES_IMAGE: &str =
    "postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58";
/// RustFS (S3).
pub const RUSTFS_IMAGE: &str =
    "rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";

/// Whether `image` is present locally.
pub fn image_present(image: &str) -> bool {
    docker(&["image", "inspect", "--format", "{{.Id}}", image]).is_some()
}

/// The `--ulimit` value for `wanted` open files, lowered to the hard limit of this process:
/// Docker refuses to raise a container above what the daemon may set, and a host with a
/// lower limit would otherwise start no container.
pub fn nofile_ulimit(wanted: u64) -> String {
    let n = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|limits| {
            let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
            line.split_whitespace().nth(4)?.parse::<u64>().ok()
        })
        .map_or(wanted, |hard| hard.min(wanted));
    format!("nofile={n}:{n}")
}

/// Whether the Docker daemon answers.
pub fn docker_available() -> bool {
    docker(&["info", "--format", "{{.ServerVersion}}"]).is_some()
}

/// A container removed (with its anonymous volumes) on drop.
pub struct Container {
    pub name: String,
    pub port: u16,
}

impl Container {
    /// Starts `image` as `rsh-workers-test-<suffix>-<pid>-<n>`, publishing `port` on an
    /// ephemeral loopback port. `None` when Docker or the image is missing (never pulls).
    pub fn start(
        suffix: &str,
        image: &str,
        env: &[(&str, &str)],
        extra: &[&str],
        port: u16,
    ) -> Option<Self> {
        if !docker_available() || !image_present(image) {
            eprintln!("rsh-workers: Docker or image {image} unavailable locally; skipping");
            return None;
        }
        let name = format!(
            "rsh-workers-test-{suffix}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let mut args: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--rm".into(),
            "--name".into(),
            name.clone(),
            "-p".into(),
            format!("127.0.0.1::{port}"),
        ];
        for (k, v) in env {
            args.push("-e".into());
            args.push(format!("{k}={v}"));
        }
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args.push(image.to_owned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        if docker(&refs).is_none() {
            eprintln!("rsh-workers: docker run {image} failed; skipping");
            let _ = Command::new("docker")
                .args(["rm", "-f", "-v", &name])
                .output();
            return None;
        }
        let mut c = Container { name, port: 0 };
        let mapped = docker(&["port", &c.name, &format!("{port}/tcp")])?;
        c.port = mapped
            .lines()
            .filter_map(|l| l.rsplit(':').next())
            .find_map(|p| p.trim().parse::<u16>().ok())?;
        Some(c)
    }

    /// Runs `args` inside the container; stdout on success.
    pub fn exec(&self, args: &[&str]) -> Option<String> {
        let mut a = vec!["exec", self.name.as_str()];
        a.extend_from_slice(args);
        docker(&a)
    }

    /// Last lines of the container's log (failure messages).
    pub fn logs(&self) -> String {
        Command::new("docker")
            .args(["logs", "--tail", "40", &self.name])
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
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.name])
            .output();
    }
}

/// Held by every test that starts containers: one container stack at a time in this binary.
pub fn stack_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}
