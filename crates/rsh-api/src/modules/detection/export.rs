//! Exporting rules to a directory the SOC's tooling deploys from (`[detection]
//! rule_export_dir`): one file per draft, `<format>/<draft>.<extension>`, replaced as a whole.
//! A reader never sees half a rule: the text is written beside its place and renamed into it.
//! The directory may be a checkout or a mounted share; keeping history is its owner's.
//! A symbolic link inside it is never followed: the export is refused and says so. (The
//! configured directory itself may be one.) The check precedes the write, so it does not
//! hold against somebody changing the directory at that very moment.

use std::io::{ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};

use rsh_base::BoxFuture;
use rsh_core::Sha256Digest;

use super::jobs::{ExportReceipt, ExportRequest, Progress, RuleRepository};

/// A [`RuleRepository`] that writes files under one directory.
#[derive(Debug)]
pub struct DirectoryRuleRepository {
    root: PathBuf,
}

impl DirectoryRuleRepository {
    /// Exports under `root`, which must be a directory this process can write to.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        if !root.is_dir() {
            return Err("it is not a directory".to_owned());
        }
        let probe = root.join(format!(".rsh-write-check-{}", std::process::id()));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .and_then(|_| std::fs::remove_file(&probe))
            .map_err(|e| format!("it cannot be written to: {e}"))?;
        Ok(Self { root })
    }
}

/// Creates the directories of `relative` under `root` and refuses any symbolic link on the
/// way, the file's own place included.
fn prepare(root: &Path, relative: &Path) -> Result<(), String> {
    let mut at = root.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        at.push(component);
        let directory = components.peek().is_some();
        let mut found = std::fs::symlink_metadata(&at);
        if directory && matches!(&found, Err(e) if e.kind() == ErrorKind::NotFound) {
            match std::fs::create_dir(&at) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.to_string()),
                _ => found = std::fs::symlink_metadata(&at),
            }
        }
        match found {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "`{}` in the rule directory is a symbolic link, which the export does not \
                     follow: nothing was written",
                    at.strip_prefix(root).unwrap_or(relative).display()
                ));
            }
            Ok(_) => {}
            Err(e) if !directory && e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Writes `content` to `root/relative`, replacing what was there in one step.
fn write_file(root: &Path, relative: &str, tag: &str, content: &[u8]) -> Result<(), String> {
    let relative = Path::new(relative);
    // The server makes these paths; a path that could leave the directory is refused anyway.
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("the path leaves the rule directory".to_owned());
    }
    let target = root.join(relative);
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err("the path names no file".to_owned());
    };
    let text = |e: std::io::Error| e.to_string();
    prepare(root, relative)?;
    let temporary = dir.join(format!(".{}.{tag}.tmp", name.to_string_lossy()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut f| {
            f.write_all(content)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, &target))
        .and_then(|()| std::fs::File::open(dir)?.sync_all());
    written.map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        text(e)
    })
}

impl RuleRepository for DirectoryRuleRepository {
    fn export<'a>(
        &'a self,
        req: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<Progress<ExportReceipt>, String>> {
        Box::pin(async move {
            let root = self.root.clone();
            let path = req.path.clone();
            let tag = req.job.to_string();
            let content = req.content.clone().into_bytes();
            let revision = Sha256Digest::of(&content).to_hex();
            tokio::task::spawn_blocking(move || write_file(&root, &path, &tag, &content))
                .await
                .map_err(|e| e.to_string())??;
            Ok(Progress::Done(ExportReceipt {
                // Relative to the configured directory: host paths stay out of responses.
                location: req.path.clone(),
                revision,
                sha256: req.sha256,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rsh-api-rules-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_rule_is_replaced_whole_and_nothing_is_left_beside_it() {
        let root = scratch("replace");
        write_file(&root, "sigma/a.yml", "job1", b"first").unwrap();
        write_file(&root, "sigma/a.yml", "job2", b"second").unwrap();
        assert_eq!(std::fs::read(root.join("sigma/a.yml")).unwrap(), b"second");
        let beside: Vec<_> = std::fs::read_dir(root.join("sigma"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(beside, ["a.yml"]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_path_cannot_leave_the_directory() {
        let root = scratch("leave");
        for path in ["../x.yml", "/etc/x.yml", "sigma/../../x.yml", "", "."] {
            assert!(write_file(&root, path, "job", b"x").is_err(), "{path:?}");
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_inside_the_directory_is_refused_not_followed() {
        use std::os::unix::fs::symlink;
        let root = scratch("link");
        let outside = scratch("link-outside");
        std::fs::write(outside.join("victim"), b"keep").unwrap();

        symlink(&outside, root.join("sigma")).unwrap();
        let e = write_file(&root, "sigma/a.yml", "job", b"x").unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        assert!(!outside.join("a.yml").exists());

        std::fs::create_dir(root.join("yara")).unwrap();
        for (name, to) in [("a.yar", "victim"), ("b.yar", "not-there")] {
            symlink(outside.join(to), root.join("yara").join(name)).unwrap();
            let e = write_file(&root, &format!("yara/{name}"), "job", b"x").unwrap_err();
            assert!(e.contains("symbolic link"), "{e}");
            assert!(root.join("yara").join(name).is_symlink());
        }
        assert_eq!(std::fs::read(outside.join("victim")).unwrap(), b"keep");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_missing_directory_is_refused_at_start() {
        let root = scratch("missing");
        assert!(DirectoryRuleRepository::open(root.join("absent")).is_err());
        assert!(DirectoryRuleRepository::open(&root).is_ok());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
