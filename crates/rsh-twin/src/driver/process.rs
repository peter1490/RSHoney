//! Running external tools (the Docker CLI) with typed arguments, a timeout and bounded output.
//!
//! Arguments are passed as a vector straight to `execve`: no shell is involved, so no string
//! is ever re-parsed. Callers build every argument from validated configuration.

use std::ffi::OsString;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

/// Output of a finished command.
#[derive(Debug)]
pub(crate) struct CommandOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    /// Standard output as trimmed text.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_owned()
    }

    /// Standard error as trimmed text, shortened for error messages.
    pub fn stderr_text(&self) -> String {
        let s = String::from_utf8_lossy(&self.stderr);
        let s = s.trim();
        match s.char_indices().nth(512) {
            Some((i, _)) => format!("{}…", s.get(..i).unwrap_or(s)),
            None => s.to_owned(),
        }
    }
}

/// Why a command could not produce an output.
#[derive(Debug)]
pub(crate) enum RunError {
    Spawn(std::io::Error),
    Timeout,
    OutputTooLarge,
    Io(std::io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "cannot start: {e}"),
            Self::Timeout => f.write_str("timed out"),
            Self::OutputTooLarge => f.write_str("output too large"),
            Self::Io(e) => write!(f, "i/o: {e}"),
        }
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(r: Option<R>, max: usize) -> Result<Vec<u8>, RunError> {
    let Some(r) = r else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    r.take(limit)
        .read_to_end(&mut out)
        .await
        .map_err(RunError::Io)?;
    if out.len() > max {
        return Err(RunError::OutputTooLarge);
    }
    Ok(out)
}

/// Runs `program args…` and waits for it, killing it on timeout.
pub(crate) async fn run(
    program: &Path,
    args: &[OsString],
    timeout: Duration,
    max_output: usize,
) -> Result<CommandOutput, RunError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(RunError::Spawn)?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let fut = async {
        let (out, err) = tokio::join!(
            read_bounded(stdout, max_output),
            read_bounded(stderr, max_output)
        );
        let status = child.wait().await.map_err(RunError::Io)?;
        Ok::<_, RunError>(CommandOutput {
            success: status.success(),
            code: status.code(),
            stdout: out?,
            stderr: err?,
        })
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        // `kill_on_drop` reaps the child when the future (holding it) is dropped.
        Err(_) => Err(RunError::Timeout),
    }
}
