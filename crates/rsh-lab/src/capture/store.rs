//! Capture directories: `manifest.json`, `runs.jsonl` and `blobs/<aa>/<sha256>`.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::capture::model::{BlobRef, CAPTURE_SCHEMA, Manifest, ProbeRun};
use crate::error::LabError;
use crate::util::sha256_hex;

/// Largest blob read back from a capture.
pub const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
/// Longest `runs.jsonl` line accepted.
pub const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;

fn blob_path(dir: &Path, sha: &str) -> Result<PathBuf, LabError> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(LabError::Capture(format!("invalid blob hash {sha:?}")));
    }
    let prefix = sha.get(..2).unwrap_or("00");
    Ok(dir.join("blobs").join(prefix).join(sha))
}

/// Writes one capture directory.
pub struct CaptureWriter {
    dir: PathBuf,
    runs: BufWriter<std::fs::File>,
    written: HashSet<String>,
    manifest: Manifest,
    count: u64,
}

impl CaptureWriter {
    /// Creates `<root>/<capture_id>/` and opens `runs.jsonl`.
    pub fn create(root: &Path, manifest: Manifest) -> Result<Self, LabError> {
        if manifest.capture_id.is_empty()
            || manifest.capture_id.contains(['/', '\\'])
            || manifest.capture_id.starts_with('.')
        {
            return Err(LabError::Invalid("invalid capture id".into()));
        }
        let dir = root.join(&manifest.capture_id);
        std::fs::create_dir_all(dir.join("blobs")).map_err(|e| LabError::io(&dir, e))?;
        let path = dir.join("runs.jsonl");
        let file = std::fs::File::create(&path).map_err(|e| LabError::io(&path, e))?;
        Ok(Self {
            dir,
            runs: BufWriter::new(file),
            written: HashSet::new(),
            manifest,
            count: 0,
        })
    }

    /// The capture directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Stores `bytes` once and returns their reference.
    pub fn put_blob(&mut self, bytes: &[u8]) -> Result<BlobRef, LabError> {
        let sha = sha256_hex(bytes);
        let r = BlobRef {
            sha256: sha.clone(),
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        };
        if self.written.contains(&sha) {
            return Ok(r);
        }
        let path = blob_path(&self.dir, &sha)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| LabError::io(parent, e))?;
        }
        if !path.exists() {
            std::fs::write(&path, bytes).map_err(|e| LabError::io(&path, e))?;
        }
        self.written.insert(sha);
        Ok(r)
    }

    /// Appends one run.
    pub fn write_run(&mut self, run: &ProbeRun) -> Result<(), LabError> {
        let line = serde_json::to_string(run)?;
        self.runs
            .write_all(line.as_bytes())
            .and_then(|()| self.runs.write_all(b"\n"))
            .map_err(|e| LabError::io(&self.dir, e))?;
        self.count += 1;
        Ok(())
    }

    /// Records a skipped probe in the manifest.
    pub fn skip(&mut self, probe: &str, reason: &str) {
        self.manifest.skipped.push(crate::capture::model::Skipped {
            probe: probe.to_owned(),
            reason: reason.to_owned(),
        });
    }

    /// Sets the list of probes the capture ran.
    pub fn set_probes(&mut self, probes: Vec<crate::capture::model::ProbeInfo>) {
        self.manifest.probes = probes;
    }

    /// Flushes runs and writes `manifest.json`. Returns the directory.
    pub fn finish(mut self) -> Result<PathBuf, LabError> {
        self.runs.flush().map_err(|e| LabError::io(&self.dir, e))?;
        self.manifest.runs = self.count;
        let path = self.dir.join("manifest.json");
        let text = serde_json::to_string_pretty(&self.manifest)?;
        std::fs::write(&path, text).map_err(|e| LabError::io(&path, e))?;
        Ok(self.dir)
    }
}

/// A capture directory read back.
#[derive(Clone, Debug)]
pub struct Capture {
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub runs: Vec<ProbeRun>,
}

impl Capture {
    /// Reads `manifest.json` and `runs.jsonl`.
    pub fn load(dir: &Path) -> Result<Self, LabError> {
        let mpath = dir.join("manifest.json");
        let text = std::fs::read_to_string(&mpath).map_err(|e| LabError::io(&mpath, e))?;
        let manifest: Manifest = serde_json::from_str(&text)
            .map_err(|e| LabError::Capture(format!("{}: {e}", mpath.display())))?;
        if manifest.schema != CAPTURE_SCHEMA {
            return Err(LabError::Capture(format!(
                "{}: unsupported schema {:?}",
                mpath.display(),
                manifest.schema
            )));
        }
        let rpath = dir.join("runs.jsonl");
        let file = std::fs::File::open(&rpath).map_err(|e| LabError::io(&rpath, e))?;
        let mut reader = BufReader::new(file);
        let mut runs = Vec::new();
        let mut line = String::new();
        let mut n = 0usize;
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take(u64::try_from(MAX_LINE_BYTES).unwrap_or(u64::MAX))
                .read_line(&mut line)
                .map_err(|e| LabError::io(&rpath, e))?;
            if read == 0 {
                break;
            }
            n += 1;
            if !line.ends_with('\n') && read >= MAX_LINE_BYTES {
                return Err(LabError::Capture(format!(
                    "{}:{n}: line too long",
                    rpath.display()
                )));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let run: ProbeRun = serde_json::from_str(trimmed)
                .map_err(|e| LabError::Capture(format!("{}:{n}: {e}", rpath.display())))?;
            runs.push(run);
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            manifest,
            runs,
        })
    }

    /// Reads a blob and checks its hash and length.
    pub fn blob(&self, r: &BlobRef) -> Result<Vec<u8>, LabError> {
        if r.len == 0 {
            return Ok(Vec::new());
        }
        if r.len > MAX_BLOB_BYTES {
            return Err(LabError::Capture(format!("blob {} too large", r.sha256)));
        }
        let path = blob_path(&self.dir, &r.sha256)?;
        let bytes = std::fs::read(&path).map_err(|e| LabError::io(&path, e))?;
        if u64::try_from(bytes.len()).ok() != Some(r.len) || sha256_hex(&bytes) != r.sha256 {
            return Err(LabError::Capture(format!("blob {} is corrupt", r.sha256)));
        }
        Ok(bytes)
    }
}
