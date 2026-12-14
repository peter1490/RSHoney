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
