//! Running the pinned tool wrappers of `lab/tools` and comparing what they concluded
//! (`lab/tools/compare.py`). Arguments are passed as an argv, never through a shell, and are
//! names of this checkout: nothing here comes from a server.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

/// Longest run of one wrapper.
const TOOL_LIMIT: Duration = Duration::from_secs(900);
/// Longest run of the comparison.
const COMPARE_LIMIT: Duration = Duration::from_secs(60);
/// Most lines of a difference kept.
const MAX_DIFF_LINES: usize = 60;
/// Longest line kept.
const MAX_LINE: usize = 300;

/// The wrappers of a lab directory, writing their runs under `work`.
#[derive(Clone, Debug)]
pub struct Wrappers {
    pub lab: PathBuf,
    pub work: PathBuf,
    pub docker: String,
}

/// What a comparison found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compared {
    Same,
    /// The lines of the difference.
    Different(Vec<String>),
}

fn tail_of(path: &Path, lines: usize) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    all.iter()
        .skip(all.len().saturating_sub(lines))
        .map(|l| l.chars().take(MAX_LINE).collect::<String>())
        .collect::<Vec<_>>()
        .join(" | ")
}

fn newest_dir(root: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    // The names are UTC stamps.
    dirs.sort();
    dirs.pop()
}

impl Wrappers {
    /// Runs `lab/tools/<tool>.sh <target> [variant]` and returns its run directory. `role`
    /// names a directory of its own under `work`, so that runs never mix.
    pub async fn run(
        &self,
        tool: &str,
        target: &str,
        variant: Option<&str>,
        role: &str,
    ) -> Result<PathBuf, String> {
        let script = self.lab.join("tools").join(format!("{tool}.sh"));
        let out = self.work.join(role);
        std::fs::create_dir_all(&out).map_err(|e| format!("{tool}: {e}"))?;
        let log = out.join(format!("{tool}.log"));
        let log_file = std::fs::File::create(&log).map_err(|e| format!("{tool}: {e}"))?;
        let errors = log_file.try_clone().map_err(|e| format!("{tool}: {e}"))?;
        // Absolute: the wrappers write to the path they are given from another directory.
        let out = std::fs::canonicalize(&out).map_err(|e| format!("{tool}: {e}"))?;
        let mut command = Command::new(&script);
        command
            .arg(target)
            .args(variant)
            .env("RSHLAB_TOOL_OUT", &out)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(errors))
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|e| format!("{tool}: cannot start {}: {e}", script.display()))?;
        // `$$` of the script, which names its tool container.
        let pid = child.id();
        match tokio::time::timeout(TOOL_LIMIT, child.wait()).await {
            Ok(Ok(status)) if status.success() => {}
            Ok(Ok(status)) => {
                return Err(format!("{tool} {target}: {status}: {}", tail_of(&log, 3)));
            }
            Ok(Err(e)) => return Err(format!("{tool} {target}: {e}")),
            Err(_) => {
                if let Some(pid) = pid {
                    let _ = Command::new(&self.docker)
                        .args(["rm", "-f", &format!("rshlab-tool-{tool}-{pid}")])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
                let _ = child.kill().await;
                return Err(format!(
                    "{tool} {target}: not done in {} s",
                    TOOL_LIMIT.as_secs()
                ));
            }
        }
        // `<tool>/<ref>-<variant>/<stamp>/`.
        std::fs::read_dir(out.join(tool))
            .ok()
            .and_then(|d| {
                d.filter_map(Result::ok)
                    .map(|e| e.path())
                    .find_map(|target| newest_dir(&target))
            })
            .ok_or_else(|| format!("{tool} {target}: it wrote no run directory"))
    }

    /// Compares the conclusions of two runs of `tool`.
    pub async fn compare(
        &self,
        tool: &str,
        reference: &Path,
        candidate: &Path,
    ) -> Result<Compared, String> {
        let run = Command::new("python3")
            .arg("-I")
            .arg(self.lab.join("tools").join("compare.py"))
            .arg(tool)
            .arg(reference)
            .arg(candidate)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(COMPARE_LIMIT, run)
            .await
            .map_err(|_| format!("{tool}: the comparison did not end"))?
            .map_err(|e| format!("{tool}: cannot run python3: {e}"))?;
        match out.status.code() {
            Some(0) => Ok(Compared::Same),
            Some(3) => Ok(Compared::Different(
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .skip(1)
                    .take(MAX_DIFF_LINES)
                    .map(|l| l.chars().take(MAX_LINE).collect())
                    .collect(),
            )),
            _ => Err(format!(
                "{tool}: the comparison failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or_default()
                    .chars()
                    .take(MAX_LINE)
                    .collect::<String>()
            )),
        }
    }
}
