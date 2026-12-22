//! The hub's revocation list on disk, so that a restart does not forget a revoked key.
//!
//! The file is JSON, `{"version":1,"revoked":["<base64 public key>", ...]}`. It is replaced
//! atomically (temporary file in the same directory, `fsync`, rename, `fsync` of the
//! directory), so a crash leaves either the old list or the new one. A file that cannot be
//! read or does not parse is an error, never an empty list; only a file that does not exist
//! yet, in a directory that does, is empty.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::atomic;
use crate::keys::PublicKey;

/// Largest list file read.
pub const MAX_FILE_BYTES: usize = 4 << 20;
/// Most keys a list holds.
pub const MAX_KEYS: usize = 65_536;
const VERSION: u32 = 1;

/// The revocation list could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    /// The file system refused.
    #[error("{}: {source}", path.display())]
    Io {
        /// The list file.
        path: PathBuf,
        /// What failed.
        source: io::Error,
    },
    /// The file is there but is not a revocation list.
    #[error("{}: not a revocation list: {reason}", path.display())]
    Corrupt {
        /// The list file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    revoked: Vec<String>,
}

/// Parses the contents of a list file.
pub fn parse(bytes: &[u8]) -> Result<Vec<PublicKey>, String> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    let doc: Document = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if doc.version != VERSION {
        return Err(format!("version {} is not {VERSION}", doc.version));
    }
    if doc.revoked.len() > MAX_KEYS {
        return Err(format!("more than {MAX_KEYS} keys"));
    }
    doc.revoked
        .iter()
        .map(|k| PublicKey::from_base64(k).map_err(|e| e.to_string()))
        .collect()
}

/// Reads the list at `path`.
pub fn load(path: &Path) -> Result<Vec<PublicKey>, RevocationError> {
    let io_error = |source| RevocationError::Io {
        path: path.to_owned(),
        source,
    };
    let corrupt = |reason| RevocationError::Corrupt {
        path: path.to_owned(),
        reason,
    };
    match fs::metadata(path) {
        // Opening a pipe would block, and a device has no list in it.
        Ok(m) if !m.is_file() => return Err(corrupt("not a regular file".to_owned())),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // A link to nothing is a list that went missing, not a first start.
            if fs::symlink_metadata(path).is_ok() {
                return Err(io_error(e));
            }
            return if atomic::parent(path).is_dir() {
                Ok(Vec::new())
            } else {
                Err(io_error(e))
            };
        }
        Err(e) => return Err(io_error(e)),
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(io_error)?;
    parse(&bytes).map_err(corrupt)
}

/// Replaces the list at `path` with `keys`.
pub fn store(path: &Path, keys: &[PublicKey]) -> Result<(), RevocationError> {
    let fail = |source| RevocationError::Io {
        path: path.to_owned(),
        source,
    };
    if keys.len() > MAX_KEYS {
        return Err(fail(io::Error::other(format!("more than {MAX_KEYS} keys"))));
    }
    let mut sorted: Vec<PublicKey> = keys.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut text = serde_json::to_vec(&Document {
        version: VERSION,
        revoked: sorted.iter().map(PublicKey::to_base64).collect(),
    })
    .map_err(|e| fail(io::Error::other(e)))?;
    text.push(b'\n');
    atomic::replace(path, &text).map_err(fail)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn key(n: u8) -> PublicKey {
        PublicKey([n; 32])
    }

    #[test]
    fn stored_lists_come_back_and_replace_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        assert_eq!(load(&path).unwrap(), Vec::new());
        store(&path, &[key(2), key(1), key(2)]).unwrap();
        assert_eq!(load(&path).unwrap(), vec![key(1), key(2)]);
        store(&path, &[]).unwrap();
        assert_eq!(load(&path).unwrap(), Vec::new());
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec!["revoked.json"], "no temporary file stays");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn whatever_is_not_a_whole_list_is_an_error_never_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let good = format!(r#"{{"version":1,"revoked":["{}"]}}"#, key(1).to_base64());
        assert_eq!(parse(good.as_bytes()).unwrap(), vec![key(1)]);
        let mut bad: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"{}".to_vec(),
            b"[]".to_vec(),
            br#"{"version":1}"#.to_vec(),
            br#"{"revoked":[]}"#.to_vec(),
            br#"{"version":2,"revoked":[]}"#.to_vec(),
            br#"{"version":1,"revoked":["short"]}"#.to_vec(),
            br#"{"version":1,"revoked":[],"extra":0}"#.to_vec(),
            br#"{"version":1,"revoked":[]}{}"#.to_vec(),
            br#"{"version":1,"revoked":[],"revoked":[]}"#.to_vec(),
            vec![b' '; MAX_FILE_BYTES + 1],
        ];
        // A truncated write, wherever it stops.
        bad.extend((0..good.len()).map(|n| good.as_bytes()[..n].to_vec()));
        for text in &bad {
            fs::write(&path, text).unwrap();
            assert!(
                matches!(load(&path), Err(RevocationError::Corrupt { .. })),
                "{:?}",
                String::from_utf8_lossy(&text[..text.len().min(80)])
            );
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(load(&path).is_err(), "a directory");
    }

    #[test]
    fn a_missing_directory_or_a_dangling_link_is_not_a_first_start() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&dir.path().join("gone/revoked.json")).is_err());
        assert!(store(&dir.path().join("gone/revoked.json"), &[]).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("revoked.json");
            std::os::unix::fs::symlink(dir.path().join("nothing"), &link).unwrap();
            assert!(load(&link).is_err());
        }
    }

    proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse(&bytes);
        }

        #[test]
        fn parsing_mangled_lists_never_panics(
            at in 0..80usize,
            with in any::<u8>(),
            keys in proptest::collection::vec(any::<[u8; 32]>(), 0..3),
        ) {
            let doc = Document {
                version: VERSION,
                revoked: keys.iter().map(|k| PublicKey(*k).to_base64()).collect(),
            };
            let mut text = serde_json::to_vec(&doc).unwrap();
            prop_assert_eq!(parse(&text).unwrap().len(), keys.len());
            if let Some(b) = text.get_mut(at) {
                *b = with;
            }
            let _ = parse(&text);
        }
    }
}
