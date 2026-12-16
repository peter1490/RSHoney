//! Files the CLI writes: downloads, exports, revealed secrets.
//!
//! Only to a path the operator names; created with mode 0600; never opened or executed; never
//! overwriting an existing file (or a symbolic link) without `--force`. With `--force` the data
//! goes to a new temporary file next to the target, renamed over it when complete, so a failed
//! download never leaves a truncated file under the target name and a link at the target is
//! replaced, not followed.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::exit::CliError;
use crate::output::sanitize::sanitize;

/// A file being written; call [`OutFile::commit`] when complete, or drop it to discard.
pub struct OutFile {
    file: Option<File>,
    tmp: Option<PathBuf>,
    target: PathBuf,
    committed: bool,
}

fn shown(p: &Path) -> String {
    sanitize(&p.display().to_string())
}

fn create_new(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

impl OutFile {
    /// Creates the output file `target` (see the module documentation).
    pub fn create(target: &Path, force: bool) -> Result<Self, CliError> {
        if target.as_os_str().is_empty() {
            return Err(CliError::usage("empty output path"));
        }
        if !force {
            let f = create_new(target).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    CliError::local(format!(
                        "{} already exists; pass --force to replace it",
                        shown(target)
                    ))
                } else {
                    CliError::local(format!("cannot create {}: {}", shown(target), e.kind()))
                }
            })?;
            return Ok(Self {
                file: Some(f),
                tmp: None,
                target: target.to_path_buf(),
                committed: false,
            });
        }
        if target.is_dir() {
            return Err(CliError::local(format!("{} is a directory", shown(target))));
        }
        let dir = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "out".to_owned());
        for i in 0..32u32 {
            let tmp = dir.join(format!(".{name}.rsh-{}-{i}.part", std::process::id()));
            match create_new(&tmp) {
                Ok(f) => {
                    return Ok(Self {
                        file: Some(f),
                        tmp: Some(tmp),
                        target: target.to_path_buf(),
                        committed: false,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(CliError::local(format!(
                        "cannot create a file in {}: {}",
                        shown(dir),
                        e.kind()
                    )));
                }
            }
        }
        Err(CliError::local(format!(
            "cannot create a temporary file in {}",
            shown(dir)
        )))
    }

    /// Appends bytes.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), CliError> {
        let target = shown(&self.target);
        match self.file.as_mut() {
            Some(f) => f
                .write_all(data)
                .map_err(|e| CliError::local(format!("cannot write {target}: {}", e.kind()))),
            None => Err(CliError::local(format!("{target} is closed"))),
        }
    }

    /// Flushes to disk and puts the file in place.
    pub fn commit(mut self) -> Result<PathBuf, CliError> {
        let target = shown(&self.target);
        if let Some(f) = self.file.take() {
            f.sync_all()
                .map_err(|e| CliError::local(format!("cannot write {target}: {}", e.kind())))?;
        }
        if let Some(tmp) = &self.tmp {
            std::fs::rename(tmp, &self.target)
                .map_err(|e| CliError::local(format!("cannot replace {target}: {}", e.kind())))?;
        }
        self.committed = true;
        Ok(self.target.clone())
    }
}

impl Drop for OutFile {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.file = None;
        let doomed = self.tmp.clone().unwrap_or_else(|| self.target.clone());
        let _ = std::fs::remove_file(doomed);
    }
}

/// Writes `data` to `target` in one go.
pub fn write_file(target: &Path, force: bool, data: &[u8]) -> Result<PathBuf, CliError> {
    let mut f = OutFile::create(target, force)?;
    f.write_all(data)?;
    f.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_overwrites_without_force() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let p = dir.path().join("out.bin");
        assert!(write_file(&p, false, b"one").is_ok());
        assert!(write_file(&p, false, b"two").is_err());
        assert_eq!(std::fs::read(&p).ok().as_deref(), Some(&b"one"[..]));
        assert!(write_file(&p, true, b"three").is_ok());
        assert_eq!(std::fs::read(&p).ok().as_deref(), Some(&b"three"[..]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p)
                .map(|m| m.permissions().mode() & 0o777)
                .ok();
            assert_eq!(mode, Some(0o600));
        }
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_links() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let victim = dir.path().join("victim");
        assert!(std::fs::write(&victim, b"keep").is_ok());
        let link = dir.path().join("link");
        assert!(std::os::unix::fs::symlink(&victim, &link).is_ok());
        assert!(write_file(&link, false, b"evil").is_err());
        assert!(write_file(&link, true, b"new").is_ok());
        assert_eq!(std::fs::read(&victim).ok().as_deref(), Some(&b"keep"[..]));
        assert_eq!(std::fs::read(&link).ok().as_deref(), Some(&b"new"[..]));
    }

    #[test]
    fn discards_on_drop() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let p = dir.path().join("partial");
        {
            let f = OutFile::create(&p, false);
            assert!(f.is_ok());
        }
        assert!(!p.exists());
    }
}
