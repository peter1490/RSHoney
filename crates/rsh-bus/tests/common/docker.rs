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

/// A Docker network of its own, removed when dropped (after its containers).
pub struct Network {
    pub name: String,
}

impl Network {
    pub fn create() -> Option<Self> {
        let name = format!(
            "rsh-bus-test-net-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        docker(&["network", "create", &name])?;
        Some(Self { name })
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["network", "rm", &self.name])
            .output();
    }
}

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
        Self::start_on(conf, None).await
    }

    /// Like [`NatsContainer::start_with`], on `network` under the given name.
    pub async fn start_on(conf: &str, network: Option<(&Network, &str)>) -> Option<Self> {
        if docker(&["info", "--format", "{{.ServerVersion}}"]).is_none() {
            eprintln!(
                "SKIPPED: rsh-bus JetStream tests: no local NATS image (Docker is unavailable)"
            );
            return None;
        }
        let Some(img) = image() else {
            eprintln!("SKIPPED: rsh-bus JetStream tests: no local nats:2.12-alpine image");
            return None;
        };
        let started = Self::run(conf, &img, network).await;
        if started.is_none() {
            eprintln!("SKIPPED: rsh-bus JetStream tests: the NATS container did not start");
        }
        started
    }

    async fn run(conf: &str, img: &str, network: Option<(&Network, &str)>) -> Option<Self> {
        let name = format!(
            "rsh-bus-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let env = format!("NATS_CONF={conf}");
        let mut args = vec![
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
        ];
        if let Some((network, alias)) = network {
            args.extend(["--network", &network.name, "--network-alias", alias]);
        }
        args.extend([
            "--entrypoint",
            "sh",
            img,
            "-c",
            "printf '%s' \"$NATS_CONF\" > /tmp/nats.conf && exec nats-server -c /tmp/nats.conf",
        ]);
        docker(&args)?;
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
