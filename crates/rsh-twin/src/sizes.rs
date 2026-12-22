//! The stored sizes of a resized pool ([`PoolConfig::state_file`](crate::PoolConfig)): a small
//! JSON file, written atomically, holding for each resized kind the sizing that was asked for
//! and the configured sizing it replaced.
//!
//! An unreadable or corrupt file is an error, never "no resize": the pool is not built on it.

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::id::TwinKind;
use crate::pool::KindSize;

const VERSION: u32 = 1;
/// Largest file read or written.
pub(crate) const MAX_FILE_BYTES: u64 = 64 * 1024;

/// One resized kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Resized {
    pub size: KindSize,
    /// The sizing of the configuration when `size` was asked for.
    pub configured: KindSize,
}

impl Resized {
    /// The sizing to use now that the configuration says `configured`. While it says what it
    /// said at the time of the resize, the resize holds. Once it says something else, neither
    /// is exceeded.
    pub fn over(&self, configured: KindSize) -> KindSize {
        if configured == self.configured {
            self.size
        } else {
            KindSize {
                warm: self.size.warm.min(configured.warm),
                max_twins: self.size.max_twins.min(configured.max_twins),
            }
        }
    }
}

pub(crate) type Stored = BTreeMap<TwinKind, Resized>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    kinds: Stored,
}

fn parse(bytes: &[u8]) -> Result<Stored, String> {
    let file: File = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if file.version != VERSION {
        return Err(format!("version {} is not {VERSION}", file.version));
    }
    for (kind, resized) in &file.kinds {
        resized
            .size
            .validate()
            .and_then(|()| resized.configured.validate())
            .map_err(|e| format!("kind {kind}: {e}"))?;
    }
    Ok(file.kinds)
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Reads the file. A missing file in an existing directory holds nothing; anything else that
/// cannot be read as such a file is an error.
pub(crate) fn load(path: &Path) -> Result<Stored, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return match std::fs::metadata(parent(path)) {
                Ok(d) if d.is_dir() => Ok(Stored::new()),
                _ => Err("its directory does not exist".into()),
            };
        }
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    // Follows a link; a dangling one is an error.
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err("too large".into());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("too large".into());
    }
    parse(&bytes)
}

/// Replaces the file atomically: a temporary file beside it, synced, renamed over it.
pub(crate) fn store(path: &Path, kinds: &Stored) -> io::Result<()> {
    let bytes = serde_json::to_vec(&File {
        version: VERSION,
        kinds: kinds.clone(),
    })
    .map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::other("the stored sizes are too large"));
    }
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("the path names no file"))?;
    let mut temporary = name.to_os_string();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = parent(path).join(temporary);
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written?;
    #[cfg(unix)]
    std::fs::File::open(parent(path))?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn size(warm: usize, max_twins: usize) -> KindSize {
        KindSize { warm, max_twins }
    }

    #[test]
    fn a_resize_holds_until_the_configuration_changes_and_never_exceeds_it() {
        let resized = Resized {
            size: size(1, 8),
            configured: size(2, 4),
        };
        assert_eq!(resized.over(size(2, 4)), size(1, 8));
        assert_eq!(resized.over(size(0, 16)), size(0, 8));
        assert_eq!(resized.over(size(3, 3)), size(1, 3));
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = parse(&data);
        }

        #[test]
        fn what_parses_is_valid(warm in 0usize..20, max in 0usize..20,
                                cw in 0usize..20, cm in 0usize..20) {
            let text = format!(
                r#"{{"version":1,"kinds":{{"web":{{"size":{{"warm":{warm},"max_twins":{max}}},"configured":{{"warm":{cw},"max_twins":{cm}}}}}}}}}"#
            );
            let ok = parse(text.as_bytes()).is_ok();
            prop_assert_eq!(ok, max >= 1 && warm <= max && cm >= 1 && cw <= cm);
        }
    }
}
