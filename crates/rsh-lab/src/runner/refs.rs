//! The lab checkout the worker runs in: published bundles under `profiles/`, references under
//! `lab/refs/`, and the lab scripts that bring a reference up and down.
//!
//! Nothing here takes a path from the control plane: a job names a profile version and a
//! reference, both of which must be plain names of directories of this checkout.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use super::JobError;
use super::stacks::{Claim, Marker};
use crate::compiler::learn::SourcesFile;
use crate::target::{TargetDef, load_target};
use crate::util::{escape_bytes, sha256_hex};

/// Largest document of a bundle or report read.
const MAX_DOCUMENT_BYTES: u64 = 8 << 20;
/// Longest `prepare.sh` (certificates, pinned downloads).
const PREPARE: Duration = Duration::from_secs(900);
/// Longest `lab/up.sh`.
pub(super) const UP: Duration = Duration::from_secs(900);
/// Longest `lab/down.sh`.
pub(super) const DOWN: Duration = Duration::from_secs(300);

/// A published profile version of this checkout.
#[derive(Debug)]
pub struct Published {
    /// `name@version`.
    pub profile: String,
    /// `profiles/<name>/<version>`.
    pub dir: PathBuf,
    /// `profiles/<name>/<version>/bundle`.
    pub bundle: PathBuf,
    /// SHA-256 of the bundle's `manifest.yaml`.
    pub manifest_sha256: String,
    /// `source.reference` of `profile.yaml`.
    pub reference: Option<String>,
    /// `source.corpus` of `profile.yaml` (`http-core@1`).
    pub corpora: Vec<String>,
    /// The captures recorded beside the bundle.
    pub captures: Vec<CaptureRecord>,
}

/// A capture manifest kept in `reports/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureRecord {
    /// Capture.
    pub capture_id: String,
    /// Reference captured.
    pub reference: String,
    /// Variant (`A`, `B`).
    pub variant: String,
    /// Probe set.
    pub set: String,
    /// Repetitions.
    pub reps: u32,
    /// The set is held out from the compiler.
    pub held_out: bool,
}

/// A reference of the lab.
#[derive(Debug)]
pub struct Reference {
    /// Directory under `lab/refs`.
    pub name: String,
    /// `lab/refs/<name>`.
    pub dir: PathBuf,
    /// The variant's `target.yaml`.
    pub target_path: PathBuf,
    /// It, read.
    pub target: TargetDef,
}

/// The checkout.
#[derive(Clone, Debug)]
pub struct Lab {
    root: PathBuf,
    /// `patched`, `unpatched` or `<profile>:patched` → reference name.
    labels: BTreeMap<String, String>,
    /// The command that asks Docker about stacks: program and leading arguments.
    pub(super) docker: Vec<String>,
}

/// A name of a reference or a profile directory: no separator, no leading dot or dash.
pub fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn refused(why: impl Into<String>) -> JobError {
    JobError::refused(why)
}

fn read(path: &Path) -> Result<Vec<u8>, JobError> {
    let file = std::fs::File::open(path)
        .map_err(|_| refused(format!("this lab has no {}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| refused(format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(refused(format!("{} is too large", path.display())));
    }
    Ok(bytes)
}

fn text<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

fn capture_record(bytes: &[u8]) -> Option<CaptureRecord> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    Some(CaptureRecord {
        capture_id: text(&v, "/capture_id")?.to_owned(),
        reference: text(&v, "/target/ref")?.to_owned(),
        variant: text(&v, "/target/variant").unwrap_or("A").to_owned(),
        set: text(&v, "/corpus/set")?.to_owned(),
        reps: v
            .pointer("/reps")
            .and_then(Value::as_u64)
            .and_then(|r| u32::try_from(r).ok())
            .unwrap_or(1),
        held_out: v.pointer("/corpus/held_out").and_then(Value::as_bool) == Some(true),
    })
}

impl Lab {
    /// Opens the checkout at `root`.
    pub fn open(root: &Path, labels: BTreeMap<String, String>) -> Result<Self, JobError> {
        let root =
            std::fs::canonicalize(root).map_err(|e| refused(format!("{}: {e}", root.display())))?;
        for needed in ["lab/refs", "lab/corpus", "lab/up.sh", "lab/down.sh"] {
            if !root.join(needed).exists() {
                return Err(refused(format!(
                    "{} is not an RSHoney checkout: no {needed}",
                    root.display()
                )));
            }
        }
        Ok(Self {
            root,
            labels,
            docker: vec!["docker".to_owned()],
        })
    }

    /// The checkout.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the worker keeps what it captured and built (git-ignored).
    pub fn work(&self) -> PathBuf {
        self.root.join("lab/out/runner")
    }

    /// The published version `name@version`.
    pub fn published(&self, profile: &str) -> Result<Published, JobError> {
        let (name, version) = profile
            .split_once('@')
            .filter(|(n, v)| plain_name(n) && plain_name(v))
            .ok_or_else(|| refused("not a profile version"))?;
        let dir = self.root.join("profiles").join(name).join(version);
        let bundle = dir.join("bundle");
        let manifest = read(&bundle.join("manifest.yaml"))?;
        let manifest_sha256 = sha256_hex(&manifest);
        let yaml: serde_yaml_ng::Value =
            serde_yaml_ng::from_slice(&read(&bundle.join("profile.yaml"))?)
                .map_err(|e| refused(format!("{profile}: profile.yaml: {e}")))?;
        let source = yaml.get("source");
        let reference = source
            .and_then(|s| s.get("reference"))
            .and_then(serde_yaml_ng::Value::as_str)
            .map(str::to_owned);
        let corpora = source
            .and_then(|s| s.get("corpus"))
            .and_then(serde_yaml_ng::Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_owned))
            .collect();
        let mut captures = Vec::new();
        let mut names: Vec<PathBuf> = std::fs::read_dir(dir.join("reports"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("capture-") && n.ends_with(".manifest.json"))
            })
            .collect();
        // Capture identifiers end with their time: the newest is last.
        names.sort();
        for path in names {
            if let Some(record) = capture_record(&read(&path)?) {
                captures.push(record);
            }
        }
        Ok(Published {
            profile: profile.to_owned(),
            dir,
            bundle,
            manifest_sha256,
            reference,
            corpora,
            captures,
        })
    }

    /// What a bundle was compiled from (`.lab/sources.json`).
    pub fn sources(&self, published: &Published) -> Result<SourcesFile, JobError> {
        SourcesFile::load(&published.bundle)
            .map_err(|e| refused(format!("{}: {e}", published.profile)))
    }

    /// The name of the reference a job means: the one asked for, where `patched` and
    /// `unpatched` go through the `--label` mapping, or the one the profile was made from.
    pub fn reference_name(
        &self,
        published: Option<&Published>,
        asked: Option<&str>,
    ) -> Result<String, JobError> {
        let Some(asked) = asked else {
            return published
                .and_then(|p| {
                    p.reference
                        .clone()
                        .or_else(|| p.captures.last().map(|c| c.reference.clone()))
                })
                .ok_or_else(|| refused("neither the job nor the profile names a reference"));
        };
        // A reference named by the job is that one: the control plane checks the result
        // against it.
        if !matches!(asked, "patched" | "unpatched") {
            return Ok(asked.to_owned());
        }
        let profile = published.and_then(|p| p.profile.split_once('@'));
        profile
            .and_then(|(name, _)| self.labels.get(&format!("{name}:{asked}")))
            .or_else(|| self.labels.get(asked))
            .cloned()
            .ok_or_else(|| {
                refused(format!(
                    "no reference is mapped to `{asked}`: start the worker with \
                     --label {asked}=<reference>"
                ))
            })
    }

    /// The reference called `name`, with the variant the profile's captures used.
    pub fn reference(
        &self,
        name: &str,
        published: Option<&Published>,
    ) -> Result<Reference, JobError> {
        if !plain_name(name) || name.starts_with('_') {
            return Err(refused("not a reference name"));
        }
        let dir = self.root.join("lab/refs").join(name);
        if !dir.join("compose.yaml").is_file() {
            return Err(refused(format!("this lab has no reference {name}")));
        }
        let recorded = published.and_then(|p| {
            p.captures
                .iter()
                .find(|c| c.reference == name)
                .map(|c| c.variant.to_ascii_lowercase())
        });
        let variant = recorded
            .filter(|v| plain_name(v) && dir.join(v).join("target.yaml").is_file())
            .unwrap_or_else(|| "a".to_owned());
        let target_path = dir.join(variant).join("target.yaml");
        if !target_path.is_file() {
            return Err(refused(format!(
                "reference {name} has no target definition"
            )));
        }
        let target =
            load_target(&target_path).map_err(|e| refused(format!("reference {name}: {e}")))?;
        Ok(Reference {
            name: name.to_owned(),
            dir,
            target_path,
            target,
        })
    }

    /// Runs the reference's `prepare.sh`, if it has one: certificates, pinned downloads,
    /// file times.
    pub async fn prepare(&self, r: &Reference) -> Result<(), JobError> {
        let script = r.dir.join("prepare.sh");
        if !script.is_file() {
            return Ok(());
        }
        script_run(&self.root, &script, &[], PREPARE)
            .await
            .map_err(|e| JobError::busy(format!("{}: prepare.sh: {e}", r.name)))
    }

    /// Brings the reference's stack up with `lab/up.sh`, which refuses a stack another
    /// checkout started. The result takes it down again if it was not running before.
    /// A stack started here is marked until it is down, see [`Lab::clear_stale_stacks`].
    pub async fn up(&self, r: &Reference, now: u64) -> Result<Stack, JobError> {
        let mut claim = self.claim_stack(&r.name).await?;
        self.take_down_left(&r.name, &mut claim).await?;
        let mut stack = Stack {
            root: self.root.clone(),
            name: r.name.clone(),
            claim: None,
        };
        let mut marker = Marker {
            since: now,
            containers: Vec::new(),
        };
        if self.stack_containers(&r.name).await?.is_empty() {
            claim
                .write(&marker)
                .map_err(|e| JobError::busy(format!("{}: {e}", r.name)))?;
            stack.claim = Some(claim);
        } else {
            claim.remove();
        }
        script_run(
            &self.root,
            &self.root.join("lab/up.sh"),
            &[&r.name, "--no-build"],
            UP,
        )
        .await
        .map_err(|e| JobError::busy(format!("{}: lab/up.sh: {e}", r.name)))?;
        if let Some(claim) = &mut stack.claim {
            marker.containers = self.stack_containers(&r.name).await?;
            claim
                .write(&marker)
                .map_err(|e| JobError::busy(format!("{}: {e}", r.name)))?;
        }
        Ok(stack)
    }
}

/// Runs a script of the lab with `bash`; the error is the end of what it printed.
pub(super) async fn script_run(
    root: &Path,
    script: &Path,
    args: &[&str],
    limit: Duration,
) -> Result<(), String> {
    let output = tokio::process::Command::new("bash")
        .arg(script)
        .args(args)
        .current_dir(root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(limit, output)
        .await
        .map_err(|_| format!("did not finish in {} s", limit.as_secs()))?
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }
    let tail = output.stderr.len().saturating_sub(300);
    Err(format!(
        "{}: {}",
        output.status,
        escape_bytes(output.stderr.get(tail..).unwrap_or_default(), 300)
    ))
}

/// A reference stack in use.
#[derive(Debug)]
pub struct Stack {
    root: PathBuf,
    name: String,
    /// Held when this worker started the stack, and takes it down.
    claim: Option<Claim>,
}

impl Stack {
    /// Takes the stack down if this worker started it.
    pub async fn down(mut self) {
        let script = self.root.join("lab/down.sh");
        if self.claim.is_none() {
            return;
        }
        // The claim stays on `self` while the script runs: a job given up then still takes
        // the stack down when this is dropped.
        let done = script_run(&self.root, &script, &[&self.name], DOWN).await;
        let claim = self.claim.take();
        match done {
            Ok(()) => {
                if let Some(claim) = claim {
                    claim.remove();
                }
            }
            // The marker stays: the next job of this reference tries again first.
            Err(e) => tracing::warn!(reference = %self.name, "lab/down.sh: {e}"),
        }
    }
}

impl Drop for Stack {
    /// The job was abandoned: take down what it started, waiting for it.
    fn drop(&mut self) {
        let Some(claim) = self.claim.take() else {
            return;
        };
        let status = std::process::Command::new("bash")
            .arg(self.root.join("lab/down.sh"))
            .arg(&self.name)
            .current_dir(&self.root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(status, Ok(s) if s.success()) {
            claim.remove();
        } else {
            tracing::warn!(reference = %self.name, "the reference stack was not removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkout() -> (tempfile::TempDir, Lab) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in ["lab/refs/nginx-9.9.9/a", "lab/corpus", "profiles"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "lab/up.sh",
            "lab/down.sh",
            "lab/refs/nginx-9.9.9/compose.yaml",
        ] {
            std::fs::write(root.join(f), "# test\n").unwrap();
        }
        std::fs::write(
            root.join("lab/refs/nginx-9.9.9/a/target.yaml"),
            "ref: nginx-9.9.9\nservices:\n  http: { host: \"127.0.0.1\", port: 1 }\n",
        )
        .unwrap();
        let bundle = root.join("profiles/nginx/9.9.9/bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("manifest.yaml"), "files: []\n").unwrap();
        std::fs::write(
            bundle.join("profile.yaml"),
            "source:\n  reference: nginx-9.9.9\n  corpus: [http-core@1]\n",
        )
        .unwrap();
        let labels = [
            ("nginx-9.9.7", "nginx-9.9.9"),
            ("patched", "nginx-9.9.9"),
            ("nginx:unpatched", "nginx-9.9.8"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
        let lab = Lab::open(root, labels).unwrap();
        (dir, lab)
    }

    #[test]
    fn a_profile_names_its_bundle_and_reference() {
        let (_dir, lab) = checkout();
        let p = lab.published("nginx@9.9.9").unwrap();
        assert_eq!(p.manifest_sha256, sha256_hex(b"files: []\n"));
        assert_eq!(p.reference.as_deref(), Some("nginx-9.9.9"));
        assert_eq!(p.corpora, ["http-core@1"]);
        let name = lab.reference_name(Some(&p), None).unwrap();
        assert_eq!(lab.reference(&name, Some(&p)).unwrap().name, "nginx-9.9.9");
        assert_eq!(
            lab.reference_name(Some(&p), Some("patched")).unwrap(),
            "nginx-9.9.9"
        );
        assert_eq!(
            lab.reference_name(Some(&p), Some("unpatched")).unwrap(),
            "nginx-9.9.8"
        );
        // A reference the job names is used under that name, whatever `--label` says.
        assert_eq!(
            lab.reference_name(Some(&p), Some("nginx-9.9.7")).unwrap(),
            "nginx-9.9.7"
        );
        assert!(lab.reference_name(None, Some("unpatched")).is_err());
        assert!(lab.reference_name(None, None).is_err());
    }

    #[test]
    fn names_from_a_job_never_leave_the_checkout() {
        let (_dir, lab) = checkout();
        for bad in [
            "nginx",
            "../x@1",
            "nginx@../..",
            "nginx@.",
            "a/b@1",
            "nginx@9.9.9/bundle",
            "@",
        ] {
            assert!(lab.published(bad).is_err(), "{bad}");
        }
        for bad in ["..", ".", "_shared", "a/b", "-rf", "nginx-9.9.9/a", ""] {
            assert!(lab.reference(bad, None).is_err(), "{bad}");
        }
        assert!(lab.reference("nginx-1.0.0", None).is_err());
    }

    #[test]
    fn another_directory_is_not_a_checkout() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Lab::open(dir.path(), BTreeMap::new()).is_err());
    }

    /// A checkout whose lab scripts and Docker are stand-ins that keep the list of running
    /// containers in `fake/ids`.
    fn stacked() -> (tempfile::TempDir, Lab) {
        let (dir, mut lab) = checkout();
        let fake = dir.path().join("fake");
        std::fs::create_dir_all(&fake).unwrap();
        std::fs::write(
            dir.path().join("lab/up.sh"),
            "printf 'c1\\nc2\\n' > fake/ids\necho \"$1\" >> fake/ups\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("lab/down.sh"),
            "echo \"$1\" >> fake/downs\n: > fake/ids\n",
        )
        .unwrap();
        std::fs::write(
            fake.join("docker.sh"),
            "d=\"$(dirname \"$0\")\"\ncase \"$1\" in\n  ps) cat \"$d/ids\" 2>/dev/null || true ;;\n  \
             inspect) cat \"$d/created\" ;;\nesac\n",
        )
        .unwrap();
        lab.docker = vec![
            "bash".to_owned(),
            fake.join("docker.sh").to_string_lossy().into_owned(),
        ];
        (dir, lab)
    }

    fn said(dir: &tempfile::TempDir, what: &str) -> Vec<String> {
        std::fs::read_to_string(dir.path().join("fake").join(what))
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    }

    fn marked(dir: &tempfile::TempDir) -> bool {
        dir.path()
            .join("lab/out/runner/stacks/nginx-9.9.9.json")
            .exists()
    }

    /// What a killed process leaves: the marker, held by nobody, and the stack running.
    fn killed(mut stack: Stack) {
        stack.claim = None;
    }

    const STARTED: &str = "2026-12-22T10:00:00.5Z";

    fn started() -> u64 {
        let t =
            time::OffsetDateTime::parse(STARTED, &time::format_description::well_known::Rfc3339)
                .unwrap();
        u64::try_from(t.unix_timestamp()).unwrap()
    }

    #[tokio::test]
    async fn a_stack_a_killed_worker_left_is_taken_down_and_no_other() {
        let (dir, lab) = stacked();
        let r = lab.reference("nginx-9.9.9", None).unwrap();
        let stack = lab.up(&r, started()).await.unwrap();
        assert!(marked(&dir));
        // A living worker holds it: nothing is done, and nobody else uses it.
        lab.clear_stale_stacks().await;
        assert!(said(&dir, "downs").is_empty());
        let busy = lab.up(&r, started()).await.unwrap_err();
        assert!(busy.retryable, "{}", busy.reason);
        killed(stack);
        lab.clear_stale_stacks().await;
        assert_eq!(said(&dir, "downs"), ["nginx-9.9.9"]);
        assert!(!marked(&dir));
        lab.clear_stale_stacks().await;
        assert_eq!(said(&dir, "downs").len(), 1);

        // What is running now is not what was started: somebody else's.
        killed(lab.up(&r, started()).await.unwrap());
        std::fs::write(dir.path().join("fake/ids"), "c1\nz9\n").unwrap();
        lab.clear_stale_stacks().await;
        assert_eq!(said(&dir, "downs").len(), 1);
        assert_eq!(said(&dir, "ids"), ["c1", "z9"]);
        assert!(!marked(&dir));
    }

    #[tokio::test]
    async fn the_next_job_does_not_use_what_was_left_and_a_running_stack_stays() {
        let (dir, lab) = stacked();
        let r = lab.reference("nginx-9.9.9", None).unwrap();
        killed(lab.up(&r, started()).await.unwrap());
        let stack = lab.up(&r, started()).await.unwrap();
        assert_eq!(said(&dir, "downs").len(), 1);
        assert_eq!(said(&dir, "ups").len(), 2);
        stack.down().await;
        assert_eq!(said(&dir, "downs").len(), 2);
        assert!(!marked(&dir));

        // A job given up takes down what it started.
        drop(lab.up(&r, started()).await.unwrap());
        assert_eq!(said(&dir, "downs").len(), 3);
        assert!(!marked(&dir));

        // One that was running before is nobody's to take down.
        std::fs::write(dir.path().join("fake/ids"), "p1\n").unwrap();
        let stack = lab.up(&r, started()).await.unwrap();
        assert!(!marked(&dir));
        stack.down().await;
        assert_eq!(said(&dir, "downs").len(), 3);
    }

    #[tokio::test]
    async fn a_worker_killed_while_starting_takes_down_what_that_start_made() {
        let (dir, lab) = stacked();
        let marker = dir.path().join("lab/out/runner/stacks/nginx-9.9.9.json");
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        let starting = format!("{{\"since\":{},\"containers\":[]}}", started());
        std::fs::write(dir.path().join("fake/ids"), "c1\n").unwrap();
        // Made an hour later: not by that start.
        std::fs::write(&marker, &starting).unwrap();
        std::fs::write(dir.path().join("fake/created"), "2026-12-22T11:00:00Z\n").unwrap();
        lab.clear_stale_stacks().await;
        assert!(said(&dir, "downs").is_empty());
        assert!(!marked(&dir));
        std::fs::write(&marker, &starting).unwrap();
        std::fs::write(dir.path().join("fake/created"), "2026-12-22T10:01:30.25Z\n").unwrap();
        lab.clear_stale_stacks().await;
        assert_eq!(said(&dir, "downs"), ["nginx-9.9.9"]);
    }
}
