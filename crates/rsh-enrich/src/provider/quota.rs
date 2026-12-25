//! The daily quota each provider has used, kept in a file across restarts.
//!
//! The file is rewritten (through a temporary file and a rename) before a request that
//! counts is sent, so that a process that dies after sending it has counted it. One file
//! serves one process.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Format version of the quota file.
const VERSION: u32 = 1;
/// Largest quota file read.
const MAX_BYTES: u64 = 64 * 1024;

/// Requests a provider has used on one UTC day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DayUse {
    /// Days since 1970-01-01, UTC.
    pub day: u64,
    pub used: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    #[serde(default)]
    providers: BTreeMap<String, DayUse>,
}

#[derive(Debug)]
pub(crate) struct QuotaFile {
    path: PathBuf,
    used: Mutex<BTreeMap<String, DayUse>>,
    /// Held while writing, so that an older state never replaces a newer one.
    writing: Mutex<()>,
}

impl QuotaFile {
    /// Reads `path`; an absent file holds nothing. A file that cannot be read is an error:
    /// starting from zero could use the day's quota twice.
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        let used = match std::fs::File::open(path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_BYTES)
                    .read_to_end(&mut bytes)
                    .map_err(|e| e.to_string())?;
                let document: Document =
                    serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if document.version != VERSION {
                    return Err(format!("version {} (expected {VERSION})", document.version));
                }
                document.providers
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.to_string()),
        };
        Ok(Self {
            path: path.to_owned(),
            used: Mutex::new(used),
            writing: Mutex::new(()),
        })
    }

    pub(crate) fn get(&self, provider: &str) -> Option<DayUse> {
        self.used.lock().get(provider).copied()
    }

    /// Notes what `provider` has used; [`QuotaFile::save`] writes it out.
    pub(crate) fn note(&self, provider: &str, used: DayUse) {
        self.used.lock().insert(provider.to_owned(), used);
    }

    /// Writes the current counts. Blocking.
    pub(crate) fn save(&self) -> std::io::Result<()> {
        let _writing = self.writing.lock();
        let document = Document {
            version: VERSION,
            providers: self.used.lock().clone(),
        };
        let bytes = serde_json::to_vec(&document)?;
        let mut name = self.path.file_name().unwrap_or_default().to_os_string();
        name.push(".tmp");
        let tmp = self.path.with_file_name(name);
        {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
        }
        std::fs::rename(&tmp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_are_kept_and_a_broken_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quota.json");
        let q = QuotaFile::open(&path).unwrap();
        assert_eq!(q.get("a"), None);
        q.note("a", DayUse { day: 7, used: 3 });
        q.save().unwrap();
        let again = QuotaFile::open(&path).unwrap();
        assert_eq!(again.get("a"), Some(DayUse { day: 7, used: 3 }));
        for broken in ["", "{", "{\"version\":2}", "{\"version\":1,\"x\":1}"] {
            std::fs::write(&path, broken).unwrap();
            assert!(QuotaFile::open(&path).is_err(), "{broken:?}");
        }
    }
}
