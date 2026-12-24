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

/// A new, empty directory under `root`. A work directory may serve many measurements, and
/// nothing an earlier run left in it can be read as this run's.
fn fresh_dir(root: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(root)?;
    for n in 1..=100_000u32 {
        let dir = root.join(format!("run-{n}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(
        "the work directory holds too many runs",
    ))
}

/// The run a wrapper made of `target` under `out`, a directory that was empty before it:
/// `<tool>/<target>-<variant>/<stamp>/` (`tool_outdir` of `lab/tools/lib.sh`), with the
/// wrapper's default variant when none was given. Only that target's, and only one.
fn run_dir(out: &Path, tool: &str, target: &str, variant: Option<&str>) -> Option<PathBuf> {
    let variant = variant.unwrap_or("a").to_ascii_lowercase();
    let of_target = out.join(tool).join(format!("{target}-{variant}"));
    let mut runs = std::fs::read_dir(of_target)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir());
    let run = runs.next()?;
    runs.next().is_none().then_some(run)
}

/// Kills every process of the group `leader` started: a script leaves its own children behind
/// when only it is killed.
pub(super) fn kill_group(leader: u32) {
    let _ = std::process::Command::new("kill")
        .args(["-KILL", "--", &format!("-{leader}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A wrapper that has not ended. Dropped unfinished (the run took too long, or the
/// measurement is being stopped), it takes its processes with it and the tool container,
/// which `tool_run` of `lab/tools/lib.sh` names `rshlab-tool-<tool>-<pid of the script>`.
struct Unfinished {
    docker: String,
    tool: String,
    script: Option<u32>,
}

impl Unfinished {
    fn ended(&mut self) {
        self.script = None;
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        let Some(pid) = self.script.take() else {
            return;
        };
        // First the processes, so that nothing can start the container after it was removed.
        kill_group(pid);
        let _ = std::process::Command::new(&self.docker)
            .args(["rm", "-f", &format!("rshlab-tool-{}-{pid}", self.tool)])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl Wrappers {
    /// Runs `lab/tools/<tool>.sh <target> [variant]` and returns its run directory, which is
    /// under a directory of this run alone, `work/<role>/run-<n>/`.
    pub async fn run(
        &self,
        tool: &str,
        target: &str,
        variant: Option<&str>,
        role: &str,
    ) -> Result<PathBuf, String> {
        let script = self.lab.join("tools").join(format!("{tool}.sh"));
        let out = fresh_dir(&self.work.join(role)).map_err(|e| format!("{tool}: {e}"))?;
        let log = out.join(format!("{tool}.log"));
        let log_file = std::fs::File::create(&log).map_err(|e| format!("{tool}: {e}"))?;
        let errors = log_file.try_clone().map_err(|e| format!("{tool}: {e}"))?;
        // Absolute: the wrappers write to the path they are given from another directory.
        let out = std::fs::canonicalize(&out).map_err(|e| format!("{tool}: {e}"))?;
        // Through bash, as their first line asks: no executable bit is relied on.
        let mut command = Command::new("bash");
        command
            .arg(&script)
            .arg(target)
            .args(variant)
            .env("RSHLAB_TOOL_OUT", &out)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(errors))
            .kill_on_drop(true);
        // A group of its own, so that abandoning the run can end all of it.
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .spawn()
            .map_err(|e| format!("{tool}: cannot start {}: {e}", script.display()))?;
        // `$$` of the script, which names its tool container.
        let mut running = Unfinished {
            docker: self.docker.clone(),
            tool: tool.to_owned(),
            script: child.id(),
        };
        match tokio::time::timeout(TOOL_LIMIT, child.wait()).await {
            Ok(Ok(status)) => {
                running.ended();
                if !status.success() {
                    return Err(format!("{tool} {target}: {status}: {}", tail_of(&log, 3)));
                }
            }
            Ok(Err(e)) => return Err(format!("{tool} {target}: {e}")),
            Err(_) => {
                return Err(format!(
                    "{tool} {target}: not done in {} s",
                    TOOL_LIMIT.as_secs()
                ));
            }
        }
        run_dir(&out, tool, target, variant)
            .ok_or_else(|| format!("{tool} {target}: it wrote no run directory of this target"))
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
