//! Helpers of the shell-service tests: node configuration with the `svc-shell` fixtures, a
//! minimal Telnet client, and the system OpenSSH client run with a private configuration.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::{Decoy, Surface};
use rsh_farm::NodeConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::common::{DECOY_IP, Fleet, crate_dir};

/// Ports of the shell surfaces.
pub const SSH_PORT: u16 = 22;
pub const TELNET_PORT: u16 = 23;
/// The honey account of the fixture persona.
pub const USER: &str = "admin";
pub const PASSWORD: &str = "correct-horse";
/// The profile name the descriptors are filed under.
pub const PROFILE_NAME: &str = "illustrative-gateway";
/// The shell prompt of the fixture dialect for `root` in its home directory.
pub const PROMPT: &str = "root@gw-edge-01:~# ";

pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-shell")
}

fn put(c: &mut NodeConfig, kind: &str, name: &str, path: PathBuf) {
    c.catalog
        .descriptors
        .entry(kind.to_owned())
        .or_default()
        .insert(name.to_owned(), path);
}

/// Points the catalogue at the shell fixtures (the persona replaces the default one).
pub fn shell_catalog(c: &mut NodeConfig) {
    let persona = fixtures().join("illustrative-persona-shell.yaml");
    for p in c.catalog.personas.values_mut() {
        *p = persona.clone();
    }
    let f = fixtures();
    let up = crate_dir().join("..");
    put(c, "ssh", PROFILE_NAME, f.join("illustrative-ssh.yaml"));
    put(
        c,
        "telnet",
        PROFILE_NAME,
        f.join("illustrative-telnet.yaml"),
    );
    put(
        c,
        "ssh-persona",
        "illustrative-modern",
        up.join("rsh-proto-ssh/tests/fixtures/illustrative-modern.yaml"),
    );
    put(
        c,
        "telnet-persona",
        "illustrative-shell",
        f.join("illustrative-telnet-persona.yaml"),
    );
    put(
        c,
        "shell-dialect",
        "illustrative-busybox",
        up.join("rsh-clishell/tests/fixtures/illustrative-busybox.yaml"),
    );
    put(
        c,
        "vfs-manifest",
        "illustrative-shell",
        f.join("illustrative-shell-fs.yaml"),
    );
    put(
        c,
        "shell-fs",
        "illustrative-special",
        f.join("illustrative-shell-special.yaml"),
    );
    c.limits.max_session_ms = 60_000;
}

pub fn surface(port: u16, protocol: &str) -> Surface {
    Surface {
        port,
        transport: Transport::Tcp,
        protocol: protocol.into(),
        tls: None,
    }
}

/// The test decoy with HTTP, SSH and Telnet surfaces.
pub fn shell_decoy(f: &Fleet) -> Decoy {
    f.decoy_with(
        &f.decoy,
        DECOY_IP,
        vec![
            Fleet::surface_http(),
            surface(SSH_PORT, "ssh"),
            surface(TELNET_PORT, "telnet"),
        ],
    )
}

// ---------------------------------------------------------------------------------------------
// Telnet
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rx {
    Data,
    Command,
    Option,
    Sub,
    SubCommand,
}

/// A Telnet client that refuses nothing and answers nothing: it strips commands from what it
/// receives and keeps the text.
pub struct TelnetClient<S> {
    io: S,
    state: Rx,
    text: Vec<u8>,
    pub closed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TelnetClient<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            state: Rx::Data,
            text: Vec::new(),
            closed: false,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state = match (self.state, b) {
                (Rx::Data, 255) => Rx::Command,
                (Rx::Data, b) => {
                    self.text.push(b);
                    Rx::Data
                }
                (Rx::Command, 255) => {
                    self.text.push(255);
                    Rx::Data
                }
                (Rx::Command, 251..=254) => Rx::Option,
                (Rx::Command, 250) => Rx::Sub,
                (Rx::Command, _) | (Rx::Option, _) => Rx::Data,
                (Rx::Sub, 255) => Rx::SubCommand,
                (Rx::Sub, _) => Rx::Sub,
                (Rx::SubCommand, 240) => Rx::Data,
                (Rx::SubCommand, _) => Rx::Sub,
            };
        }
    }

    /// Reads until the text contains `needle`; returns the text up to and including it.
    pub async fn read_until(&mut self, needle: &str) -> Result<String, String> {
        let needle = needle.as_bytes();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(i) = self.text.windows(needle.len()).position(|w| w == needle) {
                let end = i + needle.len();
                let out: Vec<u8> = self.text.drain(..end).collect();
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout_at(deadline, self.io.read(&mut buf))
                .await
                .map_err(|_| {
                    format!(
                        "timed out waiting for {:?}; have {:?}",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(&self.text)
                    )
                })?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                self.closed = true;
                return Err(format!(
                    "closed while waiting for {:?}; have {:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&self.text)
                ));
            }
            self.feed(&buf[..n]);
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        let _ = self.io.write_all(bytes).await;
    }

    /// Logs in; `Ok` with the text up to the shell prompt, `Err` with what was received when
    /// the login is refused.
    pub async fn login(&mut self, user: &str, password: &str) -> Result<String, String> {
        self.read_until("login: ").await?;
        self.send(format!("{user}\r").as_bytes()).await;
        self.read_until("Password: ").await?;
        self.send(format!("{password}\r").as_bytes()).await;
        self.read_until("# ").await
    }

    /// Runs one command line; returns what the shell printed before the next prompt (the
    /// echoed line removed).
    pub async fn command(&mut self, line: &str) -> String {
        self.send(format!("{line}\r").as_bytes()).await;
        let text = self
            .read_until(PROMPT)
            .await
            .unwrap_or_else(|e| panic!("{line}: {e}"));
        let body = text.strip_suffix(PROMPT).unwrap_or(&text);
        let body = body
            .split_once("\r\n")
            .map(|(_, rest)| rest)
            .unwrap_or(body);
        body.to_owned()
    }

    /// Reads until the server closes (true) or `secs` pass (false).
    pub async fn wait_closed(&mut self, secs: u64) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout_at(deadline, self.io.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    self.closed = true;
                    return true;
                }
                Ok(Ok(n)) => self.feed(&buf[..n]),
                Err(_) => return false,
            }
        }
    }

    pub fn into_inner(self) -> S {
        self.io
    }
}

// ---------------------------------------------------------------------------------------------
// OpenSSH
// ---------------------------------------------------------------------------------------------

/// The system OpenSSH client with a private configuration: `-F /dev/null`, a temporary
/// known-hosts file, no agent, no keys, password through `SSH_ASKPASS`. The user's `~/.ssh`
/// is never read or written.
pub struct OpenSsh {
    pub bin: PathBuf,
    pub dir: tempfile::TempDir,
}

/// What one client run produced.
#[derive(Debug)]
pub struct SshRun {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl OpenSsh {
    /// `None` (test skipped) when no `ssh` client is installed.
    pub fn find() -> Option<Self> {
        let bin = crate::common::find_tool("ssh")?;
        let dir = tempfile::tempdir().ok()?;
        let askpass = dir.path().join("askpass.sh");
        std::fs::write(
            &askpass,
            "#!/bin/sh\nprintf '%s\\n' \"$RSH_TEST_PASSWORD\"\n",
        )
        .ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).ok()?;
        }
        Some(Self { bin, dir })
    }

    pub fn known_hosts(&self) -> PathBuf {
        self.dir.path().join("known_hosts")
    }

    /// Arguments of a run against `127.0.0.1:port` as `user`, checking the host key strictly
    /// (`strict`) or accepting and recording a new one.
    pub fn command(
        &self,
        port: u16,
        user: &str,
        password: &str,
        strict: bool,
        extra: &[&str],
    ) -> tokio::process::Command {
        let mut c = tokio::process::Command::new(&self.bin);
        let kh = self.known_hosts();
        let opts: Vec<String> = vec![
            format!("UserKnownHostsFile={}", kh.display()),
            "GlobalKnownHostsFile=/dev/null".into(),
            format!(
                "StrictHostKeyChecking={}",
                if strict { "yes" } else { "accept-new" }
            ),
            "HostKeyAlias=rsh-farm-svc-shell".into(),
            "LogLevel=ERROR".into(),
            "ConnectTimeout=10".into(),
            "IdentityAgent=none".into(),
            "IdentitiesOnly=yes".into(),
            "PubkeyAuthentication=no".into(),
            "KbdInteractiveAuthentication=no".into(),
            "PreferredAuthentications=password".into(),
            "NumberOfPasswordPrompts=1".into(),
            "UpdateHostKeys=no".into(),
            "ControlMaster=no".into(),
            "ControlPath=none".into(),
            "BatchMode=no".into(),
        ];
        c.arg("-F").arg("/dev/null").arg("-p").arg(port.to_string());
        for o in opts {
            c.arg("-o").arg(o);
        }
        for a in extra {
            c.arg(a);
        }
        c.arg(format!("{user}@127.0.0.1"));
        c.env("SSH_ASKPASS", self.dir.path().join("askpass.sh"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", ":0")
            .env("HOME", self.dir.path())
            .env("RSH_TEST_PASSWORD", password)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        c
    }

    /// Runs `remote` (exec request) and waits for the client.
    pub async fn exec(
        &self,
        port: u16,
        user: &str,
        password: &str,
        strict: bool,
        remote: &str,
    ) -> SshRun {
        let mut c = self.command(port, user, password, strict, &[]);
        c.arg(remote);
        let out = tokio::time::timeout(Duration::from_secs(60), c.output())
            .await
            .unwrap_or_else(|_| panic!("ssh timed out running {remote:?}"))
            .unwrap_or_else(|e| panic!("ssh: {e}"));
        SshRun {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

/// The host keys kept under a node's state directory, by file name.
pub fn kept_host_keys(state_dir: &Path) -> Vec<(String, Vec<u8>)> {
    let dir = state_dir.join("kept/ssh-hostkey");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    std::fs::read(e.path()).ok().map(|b| (name, b))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

pub fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}
