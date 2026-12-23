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
        std::env::var("RSH_BUS_NATS_IMAGE").ok(),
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
        Self::start_with(NATS_CONF).await
    }

    /// Starts a server with `conf`, which must accept `admin`/`adminpw`.
    pub async fn start_with(conf: &str) -> Option<Self> {
        if docker(&["info", "--format", "{{.ServerVersion}}"]).is_none() {
            eprintln!("rsh-bus: Docker unavailable; skipping JetStream tests");
            return None;
        }
        let Some(img) = image() else {
            eprintln!("rsh-bus: no local NATS image (nats:2.12-alpine); skipping JetStream tests");
            return None;
        };
        let started = Self::run(conf, &img).await;
        if started.is_none() {
            eprintln!("rsh-bus: the NATS container did not start; skipping JetStream tests");
        }
        started
    }

    async fn run(conf: &str, img: &str) -> Option<Self> {
        let name = format!(
            "rsh-bus-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let env = format!("NATS_CONF={conf}");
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
            img,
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
        None
    }

    pub fn url(&self) -> String {
        format!("nats://127.0.0.1:{}", self.port)
    }

    /// Stops the server's processes, its connections staying open, or lets them go on.
    pub fn pause(&self, on: bool) {
        docker(&[if on { "pause" } else { "unpause" }, &self.name]);
    }
}

impl Drop for NatsContainer {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}
