//! Pieces shared by the virtual-machine drivers: control-socket connectors, the process
//! launcher abstraction and the service probe.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Opens a connection to a VMM control endpoint (Firecracker API socket, QMP socket).
pub trait ControlConnector: Send + Sync + 'static {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>>;
}

/// Connects to a Unix-domain socket.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct UnixSocketConnector {
    path: PathBuf,
}

#[cfg(unix)]
impl UnixSocketConnector {
    /// A connector for `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[cfg(unix)]
impl ControlConnector for UnixSocketConnector {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let s = tokio::net::UnixStream::connect(&self.path).await?;
            Ok(Box::new(s) as BoxedIo)
        })
    }
}

/// A running VMM process.
pub trait VmmProcess: Send + 'static {
    /// Whether the process is still running.
    fn is_running(&mut self) -> bool;
    /// Kills the process and waits for it.
    fn kill(&mut self) -> BoxFuture<'_, ()>;
    /// Operating-system process identifier, when there is one (for resource limits set after
    /// the launch). `None` by default.
    fn pid(&self) -> Option<u32> {
        None
    }
}

/// Starts VMM processes. The production implementation spawns the binary directly (no shell);
/// tests substitute a fake.
pub trait VmmLauncher: Send + Sync + 'static {
    fn launch(&self, program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>>;
}

/// Spawns real processes with `kill_on_drop`, stdin, stdout and stderr detached.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessLauncher;

struct ChildProcess(tokio::process::Child);

impl VmmProcess for ChildProcess {
    fn is_running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.0.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(10), self.0.wait()).await;
        })
    }

    fn pid(&self) -> Option<u32> {
        self.0.id()
    }
}

/// Sets the largest file `pid` may write (`RLIMIT_FSIZE`, soft and hard). Linux only; an
/// error elsewhere.
pub(crate) fn limit_file_size(pid: u32, bytes: u64) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Pid, Resource, Rlimit, prlimit};
        let pid = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| std::io::Error::other("invalid pid"))?;
        prlimit(
            Some(pid),
            Resource::Fsize,
            Rlimit {
                current: Some(bytes),
                maximum: Some(bytes),
            },
        )
        .map(|_| ())
        .map_err(std::io::Error::from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, bytes);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "per-process file size limits need Linux",
        ))
    }
}

/// `tc` invocations limiting `dev` to `kbit` per direction: a token bucket on egress (towards
/// the guest) and a policer on ingress (from the guest). The first may fail (no ingress qdisc
/// yet); the others must succeed.
pub(crate) fn tc_commands(dev: &str, kbit: u32, bytes_per_sec: u64) -> Vec<Vec<OsString>> {
    let burst = (bytes_per_sec / 10).max(16 * 1024).to_string();
    let rate = format!("{kbit}kbit");
    let v = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
    vec![
        v(&["qdisc", "del", "dev", dev, "ingress"]),
        v(&["qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"]),
        v(&[
            "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "all", "prio", "1", "u32",
            "match", "u32", "0", "0", "police", "rate", &rate, "burst", &burst, "drop", "flowid",
            ":1",
        ]),
        v(&[
            "qdisc", "replace", "dev", dev, "root", "tbf", "rate", &rate, "burst", &burst,
            "latency", "400ms",
        ]),
    ]
}

impl VmmLauncher for ProcessLauncher {
    fn launch(&self, program: &Path, args: &[OsString]) -> std::io::Result<Box<dyn VmmProcess>> {
        let child = tokio::process::Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        Ok(Box::new(ChildProcess(child)))
    }
}

/// Shared handle to a launcher.
pub type SharedLauncher = Arc<dyn VmmLauncher>;

/// Waits until `connector` accepts a connection, polling every 20 ms.
pub(crate) async fn wait_for_control(
    connector: &dyn ControlConnector,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match connector.connect().await {
            Ok(io) => {
                drop(io);
                return Ok(());
            }
            Err(e) if tokio::time::Instant::now() >= deadline => {
                return Err(format!("control socket not ready: {e}"));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

/// A service is up when a fresh connection either produces data or stays open for `hold`.
/// (A forwarder or proxy in front of a refusing service closes the connection at once.)
pub(crate) async fn probe_service(addr: SocketAddr, hold: Duration) -> Result<(), String> {
    let mut s = tokio::time::timeout(hold.saturating_mul(3), TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let mut b = [0u8; 1];
    match tokio::time::timeout(hold, s.read(&mut b)).await {
        Err(_) | Ok(Ok(1..)) => Ok(()),
        Ok(Ok(0)) => Err("connection closed at once (service not accepting)".into()),
        Ok(Err(e)) => Err(e.to_string()),
    }
}

/// Removes a per-twin runtime directory that this driver created under `root`. Refuses any
/// path that is not exactly `root/<twin id>`.
pub(crate) fn remove_runtime_dir(root: &Path, dir: &Path) -> std::io::Result<()> {
    if dir.parent() != Some(root) {
        return Err(std::io::Error::other(
            "refusing to remove a foreign directory",
        ));
    }
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Lists the twin runtime directories under `root` (entries named by a twin identifier).
#[cfg(target_os = "linux")]
pub(crate) fn runtime_dirs(root: &Path) -> std::io::Result<Vec<(crate::id::TwinId, PathBuf)>> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries.take(100_000) {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Ok(id) = crate::id::TwinId::parse(&name)
            && entry.file_type()?.is_dir()
        {
            out.push((id, entry.path()));
        }
    }
    Ok(out)
}

/// Finding and killing VMM processes left by an earlier run (Linux `/proc`).
#[cfg(target_os = "linux")]
pub(crate) mod leftovers {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;

    use crate::id::TwinId;

    /// Longest command line read from `/proc/<pid>/cmdline`.
    const MAX_CMDLINE: u64 = 64 * 1024;

    /// A process to kill.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Leftover {
        pub pid: i32,
        pub twin: TwinId,
        cmdline: Vec<u8>,
    }

    fn read_cmdline(pid: i32) -> Option<Vec<u8>> {
        use std::io::Read;
        let f = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
        let mut out = Vec::new();
        f.take(MAX_CMDLINE).read_to_end(&mut out).ok()?;
        Some(out)
    }

    /// Whether `dir` is the root directory of the process, for jailed processes. The link
    /// `/proc/<pid>/root` of a process that changed its root with `pivot_root` reads `/`,
    /// so the two directories are compared as files.
    pub(crate) fn has_root(pid: i32, dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        match (
            std::fs::metadata(format!("/proc/{pid}/root")),
            std::fs::metadata(dir),
        ) {
            (Ok(root), Ok(dir)) => root.dev() == dir.dev() && root.ino() == dir.ino(),
            _ => false,
        }
    }

    /// Processes whose program file name is in `programs` and whose arguments carry
    /// `id_flag <value>` where `id_of(value)` names a twin, accepted by
    /// `owned(pid, twin, args)`.
    pub(crate) fn find(
        programs: &[&OsStr],
        id_flag: &str,
        id_of: &dyn Fn(&str) -> Option<TwinId>,
        owned: &dyn Fn(i32, &TwinId, &[&OsStr]) -> bool,
    ) -> Vec<Leftover> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return out;
        };
        let me = std::process::id();
        for entry in entries.take(1_000_000).flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|p| *p > 1 && u32::try_from(*p).ok() != Some(me))
            else {
                continue;
            };
            let Some(cmdline) = read_cmdline(pid) else {
                continue;
            };
            let args: Vec<&OsStr> = cmdline
                .split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(OsStr::from_bytes)
                .collect();
            let Some(prog) = args.first().and_then(|a| Path::new(a).file_name()) else {
                continue;
            };
            if !programs.contains(&prog) {
                continue;
            }
            let twin = args
                .windows(2)
                .find(|w| w.first().is_some_and(|f| *f == OsStr::new(id_flag)))
                .and_then(|w| w.get(1))
                .and_then(|v| v.to_str())
                .and_then(id_of);
            let Some(twin) = twin else {
                continue;
            };
            if owned(pid, &twin, &args) {
                out.push(Leftover { pid, twin, cmdline });
            }
        }
        out
    }

    /// Kills `victims` (SIGKILL through a pidfd, after checking the command line is still the
    /// one that was matched) and waits up to `wait` for them to disappear. Returns the number
    /// killed, or the pids still alive.
    pub(crate) async fn kill(victims: &[Leftover], wait: Duration) -> Result<usize, Vec<i32>> {
        use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
        let mut killed = 0usize;
        for v in victims {
            let Some(pid) = Pid::from_raw(v.pid) else {
                continue;
            };
            match pidfd_open(pid, PidfdFlags::empty()) {
                Ok(fd) => {
                    // The pidfd pins the process: if the command line still matches, the
                    // signal reaches the process that was matched, never a reused pid.
                    if read_cmdline(v.pid).as_deref() == Some(v.cmdline.as_slice())
                        && pidfd_send_signal(&fd, Signal::KILL).is_ok()
                    {
                        killed += 1;
                    }
                }
                Err(_) => {
                    if read_cmdline(v.pid).as_deref() == Some(v.cmdline.as_slice())
                        && rustix::process::kill_process(pid, Signal::KILL).is_ok()
                    {
                        killed += 1;
                    }
                }
            }
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let alive: Vec<i32> = victims
                .iter()
                .filter(|v| read_cmdline(v.pid).as_deref() == Some(v.cmdline.as_slice()))
                .map(|v| v.pid)
                .collect();
            if alive.is_empty() {
                return Ok(killed);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(alive);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
