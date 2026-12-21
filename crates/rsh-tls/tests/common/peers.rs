//! Drivers for the external TLS clients: `openssl s_client` and Node (whose bundled OpenSSL
//! is usually newer than the system's). A test whose peer, or peer feature, is missing says
//! why and passes.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{find_tool, fixture_path, roots_pem};

/// The system OpenSSL 3 command line, if there is one.
pub fn openssl() -> Option<PathBuf> {
    find_tool(&[
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "openssl",
    ])
    .filter(|p| {
        // LibreSSL's s_client lacks several options used here; require OpenSSL 3.
        Command::new(p)
            .arg("version")
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"OpenSSL 3"))
    })
}

/// [`openssl`], printing why the test is skipped when it is missing.
pub fn openssl_or_skip() -> Option<PathBuf> {
    let tool = openssl();
    if tool.is_none() {
        eprintln!("SKIP: OpenSSL 3 command line not found");
    }
    tool
}

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    open_streams: u8,
}

type Shared = Arc<(Mutex<Output>, Condvar)>;

fn collect(shared: &Shared, mut from: impl Read + Send + 'static) {
    let shared = shared.clone();
    shared
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .open_streams += 1;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            let n = from.read(&mut buf).unwrap_or(0);
            let mut out = shared.0.lock().unwrap_or_else(|e| e.into_inner());
            if n == 0 {
                out.open_streams -= 1;
            } else {
                out.bytes.extend_from_slice(buf.get(..n).unwrap_or(&[]));
            }
            shared.1.notify_all();
            if n == 0 {
                break;
            }
        }
    });
}

/// A child process with its input open and its two outputs collected.
pub struct Process {
    child: Child,
    stdin: Option<ChildStdin>,
    shared: Shared,
    /// How far [`Process::wait_for`] has consumed the output.
    seen: usize,
}

/// Longest wait for any single thing a client is expected to print.
const PATIENCE: Duration = Duration::from_secs(20);

impl Process {
    pub fn spawn(mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => panic!("spawn {command:?}: {e}"),
        };
        let shared = Shared::default();
        if let Some(out) = child.stdout.take() {
            collect(&shared, out);
        }
        if let Some(err) = child.stderr.take() {
            collect(&shared, err);
        }
        Self {
            stdin: child.stdin.take(),
            child,
            shared,
            seen: 0,
        }
    }

    pub fn send(&mut self, data: &[u8]) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin.write_all(data);
            let _ = stdin.flush();
        }
    }

    pub fn output(&self) -> String {
        let out = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&out.bytes).into_owned()
    }

    /// Waits until `needle` appears after what earlier calls consumed. Panics with the whole
    /// output when the child ends or stays silent instead.
    pub fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + PATIENCE;
        let mut out = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let tail = out.bytes.get(self.seen..).unwrap_or(&[]);
            if let Some(at) = tail
                .windows(needle.len().max(1))
                .position(|w| w == needle.as_bytes())
            {
                self.seen += at + needle.len();
                return;
            }
            let now = Instant::now();
            if out.open_streams == 0 || now >= deadline {
                panic!(
                    "client never printed {needle:?}:\n{}",
                    String::from_utf8_lossy(&out.bytes)
                );
            }
            out = self
                .shared
                .1
                .wait_timeout(out, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Closes the input, waits for the child to end (killing it if it does not) and returns
    /// whether it succeeded, with everything it printed.
    pub fn finish(mut self) -> (bool, String) {
        drop(self.stdin.take());
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => break None,
            }
        };
        if status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // Let the collector threads drain the pipes.
        let mut out = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        while out.open_streams > 0 && Instant::now() < deadline {
            out = self
                .shared
                .1
                .wait_timeout(out, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let text = String::from_utf8_lossy(&out.bytes).into_owned();
        drop(out);
        (status.is_some_and(|s| s.success()), text)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `openssl s_client` connected to `port`, verifying the test PKI for `localhost`. Without
/// `-quiet`, so that it prints the session and obeys its one-letter commands.
pub fn s_client(tool: &std::path::Path, port: u16, args: &[&str]) -> Process {
    let mut c = Command::new(tool);
    c.arg("s_client")
        .arg("-connect")
        .arg(format!("127.0.0.1:{port}"))
        .args(["-servername", "localhost", "-verify_hostname", "localhost"])
        .arg("-verify_return_error")
        .arg("-CAfile")
        .arg(roots_pem())
        .args(args);
    Process::spawn(c)
}

/// Node and the version of the OpenSSL it bundles.
pub fn node() -> Option<&'static (PathBuf, (u32, u32))> {
    static NODE: OnceLock<Option<(PathBuf, (u32, u32))>> = OnceLock::new();
    NODE.get_or_init(|| {
        let path = find_tool(&["node"])?;
        let out = Command::new(&path)
            .args(["-p", "process.versions.openssl"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut parts = text.trim().split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Some((path, (major, minor)))
    })
    .as_ref()
}

/// Runs `tests/peers/tls_peer.mjs` with `config` (plus the port and the roots) and returns
/// its report, one value per connection. `None` (with the reason printed) without a Node
/// whose OpenSSL is at least `need`.
pub fn node_client(
    port: u16,
    need: (u32, u32),
    mut config: serde_json::Value,
) -> Option<Vec<serde_json::Value>> {
    let Some((path, have)) = node() else {
        eprintln!("SKIP: node not found");
        return None;
    };
    if *have < need {
        eprintln!(
            "SKIP: node bundles OpenSSL {}.{}, {}.{} needed",
            have.0, have.1, need.0, need.1
        );
        return None;
    }
    config["port"] = port.into();
    config["ca"] = roots_pem().display().to_string().into();
    let mut c = Command::new(path);
    c.arg(fixture_path("../peers/tls_peer.mjs"))
        .arg(config.to_string());
    let (ok, text) = Process::spawn(c).finish();
    let report: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert!(ok && !report.is_empty(), "node client failed:\n{text}");
    Some(report)
}
