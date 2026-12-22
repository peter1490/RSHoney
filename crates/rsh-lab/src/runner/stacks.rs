//! The reference stacks a worker started, kept on disk until they are taken down.
//!
//! A worker killed during a score or drift job cannot take its stack down, and the next job
//! would capture whatever that stack has become. Each stack the worker starts has a marker
//! under `lab/out/runner/stacks`, locked while the worker lives. A marker nobody holds is a
//! stack left behind: the worker takes down what it started, and nothing else.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::JobError;
use super::refs::{DOWN, Lab, UP, plain_name, script_run};

/// Difference tolerated between this machine's clock and the Docker daemon's, seconds.
const SLACK: u64 = 120;
/// Largest marker read.
const MAX_MARKER_BYTES: u64 = 64 << 10;
/// Longest one question to Docker takes.
const ASK: Duration = Duration::from_secs(60);
/// Tries, this far apart, before a lock counts as held by another worker.
const LOCK_TRIES: u32 = 40;
const LOCK_WAIT: Duration = Duration::from_millis(50);

/// What a worker remembers of a stack it started.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Marker {
    /// When `lab/up.sh` was about to run, Unix seconds.
    pub since: u64,
    /// The containers it started; empty while it runs.
    pub containers: Vec<String>,
}

/// The marker of one reference, held: no other worker acts on that reference's stack.
#[derive(Debug)]
pub(super) struct Claim {
    path: PathBuf,
    file: File,
}

impl Claim {
    /// `None` when a living worker holds it.
    ///
    /// A process being started holds a copy of every descriptor until it has: a lock that
    /// was just released can still look held for that long, hence the tries.
    async fn take(path: &Path) -> io::Result<Option<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        for _ in 0..LOCK_TRIES {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Some(Self {
                        path: path.to_owned(),
                        file,
                    }));
                }
                Err(TryLockError::WouldBlock) => tokio::time::sleep(LOCK_WAIT).await,
                Err(TryLockError::Error(e)) => return Err(e),
            }
        }
        Ok(None)
    }

    /// `None` for a marker that says nothing: a new one, or one cut while it was written.
    fn read(&mut self) -> io::Result<Option<Marker>> {
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        (&self.file)
            .take(MAX_MARKER_BYTES)
            .read_to_end(&mut bytes)?;
        Ok(serde_json::from_slice(&bytes).ok())
    }

    pub(super) fn write(&mut self, marker: &Marker) -> io::Result<()> {
        let bytes = serde_json::to_vec(marker).map_err(io::Error::other)?;
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&bytes)
    }

    /// Forgets the stack: there is nothing of this worker's left.
    pub(super) fn remove(self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            tracing::warn!("{}: {e}", self.path.display());
        }
    }
}

fn busy(e: impl std::fmt::Display) -> JobError {
    JobError::busy(e.to_string())
}

impl Lab {
    fn stack_markers(&self) -> PathBuf {
        self.work().join("stacks")
    }

    /// The marker of `name`'s stack, held by the caller until it drops it.
    pub(super) async fn claim_stack(&self, name: &str) -> Result<Claim, JobError> {
        let dir = self.stack_markers();
        std::fs::create_dir_all(&dir).map_err(busy)?;
        Claim::take(&dir.join(format!("{name}.json")))
            .await
            .map_err(busy)?
            .ok_or_else(|| JobError::busy("another lab worker is using this reference"))
    }

    async fn ask_docker(&self, args: &[&str]) -> Result<String, JobError> {
        let (program, before) = self
            .docker
            .split_first()
            .ok_or_else(|| JobError::busy("no Docker command"))?;
        let answer = tokio::time::timeout(
            ASK,
            tokio::process::Command::new(program)
                .args(before)
                .args(args)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        match answer {
            Ok(Ok(o)) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
            _ => Err(JobError::busy("Docker does not answer")),
        }
    }

    /// The containers of the reference's compose project, running or not.
    pub(super) async fn stack_containers(&self, name: &str) -> Result<Vec<String>, JobError> {
        let project = format!("rshlab-{}", name.replace('.', "-")).to_ascii_lowercase();
        let filter = format!("label=com.docker.compose.project={project}");
        let listed = self
            .ask_docker(&["ps", "-aq", "--no-trunc", "--filter", &filter])
            .await?;
        Ok(listed.split_whitespace().map(str::to_owned).collect())
    }

    /// Whether every one of `ids` is a container the worker of `marker` started.
    async fn started_by(&self, marker: &Marker, ids: &[String]) -> Result<bool, JobError> {
        if !marker.containers.is_empty() {
            return Ok(ids.iter().all(|i| marker.containers.contains(i)));
        }
        // It was killed while `lab/up.sh` ran: only what that run can have made.
        let mut args = vec!["inspect", "--format", "{{.Created}}"];
        args.extend(ids.iter().map(String::as_str));
        let created = self.ask_docker(&args).await?;
        let made: Vec<u64> = created
            .split_whitespace()
            .filter_map(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
            .filter_map(|t| u64::try_from(t.unix_timestamp()).ok())
            .collect();
        let from = marker.since.saturating_sub(SLACK);
        let to = marker
            .since
            .saturating_add(UP.as_secs())
            .saturating_add(SLACK);
        Ok(made.len() == ids.len() && made.iter().all(|t| (from..=to).contains(t)))
    }

    /// Takes down what a worker that is gone left of `name`'s stack. An error when it could
    /// not: the stack must not be used then, and the marker stays.
    pub(super) async fn take_down_left(
        &self,
        name: &str,
        claim: &mut Claim,
    ) -> Result<(), JobError> {
        let Some(marker) = claim.read().map_err(busy)? else {
            return Ok(());
        };
        let ids = self.stack_containers(name).await?;
        if !ids.is_empty() && self.started_by(&marker, &ids).await? {
            tracing::warn!(
                reference = name,
                "taking down the stack a worker that is gone left running"
            );
            script_run(self.root(), &self.root().join("lab/down.sh"), &[name], DOWN)
                .await
                .map_err(|e| {
                    JobError::busy(format!(
                        "{name}: a stack this lab left running could not be removed: {e}"
                    ))
                })?;
        }
        // Nothing of this worker's is left.
        claim.file.set_len(0).map_err(busy)
    }

    /// Takes down every stack a worker that is gone left running. Stacks other workers hold,
    /// and stacks nobody marked, are left alone.
    pub async fn clear_stale_stacks(&self) {
        let Ok(entries) = std::fs::read_dir(self.stack_markers()) else {
            return;
        };
        for path in entries.filter_map(Result::ok).map(|e| e.path()) {
            let name = path
                .file_stem()
                .and_then(|n| n.to_str())
                .filter(|n| plain_name(n) && path.extension().is_some_and(|e| e == "json"));
            let Some(name) = name else {
                continue;
            };
            match Claim::take(&path).await {
                Ok(Some(mut claim)) => match self.take_down_left(name, &mut claim).await {
                    Ok(()) => claim.remove(),
                    Err(e) => tracing::warn!("{}", e.reason),
                },
                Ok(None) => {}
                Err(e) => tracing::warn!("{}: {e}", path.display()),
            }
        }
    }
}
