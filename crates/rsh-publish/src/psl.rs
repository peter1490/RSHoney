//! Public-suffix list, loaded from a file the operator supplies.
//!
//! The crate embeds no list: a registry-level name (`co.uk`, a hosting provider's shared
//! suffix) published as a blocking domain would cut off everything registered under it, and a
//! list written from memory would be both incomplete and stale. The operator downloads the
//! list from its publisher (`scripts/fetch-public-suffix-list.sh`), reviews it, and points
//! [`PublicSuffixPolicy::file`] at it. A compiler built from such a policy reads the file
//! again whenever it changes ([`PublicSuffixFile`]); a list loaded with
//! [`PublicSuffixList::load`] and handed to
//! [`crate::FeedCompiler::with_public_suffix_list`] stays as it is.
//!
//! Format (the publisher's): one rule per line, the rule ends at the first whitespace; lines
//! starting with `//` are comments; `*.example` is a wildcard rule, `!www.example` an
//! exception. The `===BEGIN PRIVATE DOMAINS===` comment starts the private section, which is
//! kept unless `include_private` is off. Rules are converted to ASCII (IDNA) like domain
//! indicators.
//!
//! Matching follows the publisher's algorithm: an exception rule wins; otherwise the matching
//! rule with the most labels; no match means the implicit rule `*` (the top-level label).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::indicator::canonical_domain;

fn default_true() -> bool {
    true
}
fn default_max_bytes() -> u64 {
    16 * 1024 * 1024
}

/// Where a feed's public-suffix list comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicSuffixPolicy {
    /// Path of the list file, supplied by the operator.
    pub file: PathBuf,
    /// Keep the private section (shared hosting suffixes). On by default: those suffixes are
    /// exactly what a blocking feed must never carry.
    #[serde(default = "default_true")]
    pub include_private: bool,
    /// Largest file accepted, bytes.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    /// Expected hex SHA-256 of the file: loading fails when the file differs (pins the
    /// reviewed copy).
    #[serde(default)]
    pub sha256: Option<String>,
}

/// The list could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublicSuffixError {
    /// The file could not be read.
    #[error("public-suffix list {path}: {detail}")]
    Io {
        /// The path.
        path: String,
        /// What failed.
        detail: String,
    },
    /// The file is larger than `max_bytes`.
    #[error("public-suffix list is larger than {0} bytes")]
    TooLarge(u64),
    /// The file is not UTF-8.
    #[error("public-suffix list is not UTF-8")]
    Encoding,
    /// The digest does not match `sha256`.
    #[error("public-suffix list digest {actual} does not match the configured {expected}")]
    Digest {
        /// Configured.
        expected: String,
        /// Of the file.
        actual: String,
    },
    /// A rule is malformed.
    #[error("public-suffix list line {line}: {detail}")]
    Rule {
        /// 1-based line number.
        line: usize,
        /// What is wrong.
        detail: String,
    },
    /// More rules than accepted.
    #[error("public-suffix list has more than {0} rules")]
    TooManyRules(usize),
    /// No rule at all (wrong file).
    #[error("public-suffix list has no rule")]
    Empty,
}

/// Most rules accepted (the published list has well under this).
pub const MAX_RULES: usize = 200_000;

/// A parsed public-suffix list.
#[derive(Clone, Default)]
pub struct PublicSuffixList {
    rules: HashSet<String>,
    wildcards: HashSet<String>,
    exceptions: HashSet<String>,
    sha256: String,
}

impl std::fmt::Debug for PublicSuffixList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicSuffixList")
            .field("rules", &self.rules.len())
            .field("wildcards", &self.wildcards.len())
            .field("exceptions", &self.exceptions.len())
            .field("sha256", &self.sha256)
            .finish()
    }
}

impl PublicSuffixList {
    /// Parses the text of a list.
    pub fn parse(text: &str, include_private: bool) -> Result<Self, PublicSuffixError> {
        let mut out = PublicSuffixList {
            sha256: hex::encode(Sha256::digest(text.as_bytes())),
            ..Self::default()
        };
        let mut private = false;
        let mut count = 0usize;
        for (i, raw) in text.lines().enumerate() {
            let line_no = i.saturating_add(1);
            let line = raw.trim();
            if let Some(comment) = line.strip_prefix("//") {
                if comment.contains("===BEGIN PRIVATE DOMAINS===") {
                    private = true;
                } else if comment.contains("===END PRIVATE DOMAINS===") {
                    private = false;
                }
                continue;
            }
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if private && !include_private {
                continue;
            }
            let bad = |detail: &str| PublicSuffixError::Rule {
                line: line_no,
                detail: detail.to_owned(),
            };
            if rule.len() > 253 {
                return Err(bad("rule longer than 253 bytes"));
            }
            let canon = |s: &str| canonical_domain(s, 1).map_err(|_| bad("invalid domain"));
            if let Some(rest) = rule.strip_prefix('!') {
                out.exceptions.insert(canon(rest)?);
            } else if let Some(rest) = rule.strip_prefix("*.") {
                out.wildcards.insert(canon(rest)?);
            } else if rule.contains('*') {
                return Err(bad("a wildcard is only accepted as the leftmost label"));
            } else {
                out.rules.insert(canon(rule)?);
            }
            count = count.saturating_add(1);
            if count > MAX_RULES {
                return Err(PublicSuffixError::TooManyRules(MAX_RULES));
            }
        }
        if count == 0 {
            return Err(PublicSuffixError::Empty);
        }
        Ok(out)
    }

    /// Reads and parses a list file under `policy`.
    pub fn load(policy: &PublicSuffixPolicy) -> Result<Self, PublicSuffixError> {
        let bytes = read_bounded(&policy.file, policy.max_bytes)?;
        if let Some(expected) = &policy.sha256 {
            let actual = hex::encode(Sha256::digest(&bytes));
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(PublicSuffixError::Digest {
                    expected: expected.trim().to_ascii_lowercase(),
                    actual,
                });
            }
        }
        let text = String::from_utf8(bytes).map_err(|_| PublicSuffixError::Encoding)?;
        Self::parse(&text, policy.include_private)
    }

    /// Hex SHA-256 of the list text.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Rules in the list (normal, wildcard and exception).
    pub fn len(&self) -> usize {
        self.rules
            .len()
            .saturating_add(self.wildcards.len())
            .saturating_add(self.exceptions.len())
    }

    /// True when the list has no rule.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The public suffix of a canonical (lower-case ASCII) domain.
    pub fn public_suffix<'d>(&self, domain: &'d str) -> &'d str {
        let domain = domain.trim_end_matches('.');
        // Byte offsets where each suffix starts, from the shortest suffix (one label) up.
        let mut starts = vec![domain.len()];
        for (i, b) in domain.bytes().enumerate().rev() {
            if b == b'.' {
                starts.push(i.saturating_add(1));
            }
        }
        starts.push(0);
        starts.dedup();
        // starts[k] = start of the suffix with k labels (k ≥ 1); starts[0] = end.
        let suffix = |k: usize| -> Option<&'d str> { starts.get(k).and_then(|&s| domain.get(s..)) };
        let labels = starts.len().saturating_sub(1);
        let mut best = 1usize;
        for k in 1..=labels {
            let Some(s) = suffix(k) else { continue };
            if self.exceptions.contains(s) {
                // The exception's own labels minus the leftmost one.
                return suffix(k.saturating_sub(1).max(1)).unwrap_or(domain);
            }
            if self.rules.contains(s) {
                best = best.max(k);
            }
            if k >= 2
                && let Some(parent) = suffix(k.saturating_sub(1))
                && self.wildcards.contains(parent)
            {
                best = best.max(k);
            }
        }
        suffix(best.min(labels.max(1))).unwrap_or(domain)
    }

    /// Whether `domain` (canonical) is itself a public suffix: a registry-level name.
    pub fn is_public_suffix(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.');
        !d.is_empty() && self.public_suffix(d) == d
    }

    /// The registrable domain (public suffix plus one label), `None` for a public suffix.
    pub fn registrable_domain<'d>(&self, domain: &'d str) -> Option<&'d str> {
        let d = domain.trim_end_matches('.');
        let ps = self.public_suffix(d);
        if ps.len() >= d.len() {
            return None;
        }
        let head = d.get(..d.len().saturating_sub(ps.len()).saturating_sub(1))?;
        let start = head.rfind('.').map_or(0, |i| i.saturating_add(1));
        d.get(start..)
    }
}

/// What tells one version of a file from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
    file: u64,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let file = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let file = 0;
    Some(Stamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        file,
    })
}

struct Loaded {
    list: Arc<PublicSuffixList>,
    seen: Option<Stamp>,
    error: Option<PublicSuffixError>,
}

/// A public-suffix list that follows its file.
///
/// [`PublicSuffixFile::current`] looks at the file's time, size and identity and reads it
/// again when they changed. A new version that cannot be used (unreadable, malformed,
/// not the pinned `sha256`, removed) leaves the last good one in place and is reported by
/// [`PublicSuffixFile::last_error`].
pub struct PublicSuffixFile {
    policy: PublicSuffixPolicy,
    loaded: Mutex<Loaded>,
}

impl std::fmt::Debug for PublicSuffixFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicSuffixFile")
            .field("file", &self.policy.file)
            .field("list", &self.loaded.lock().list)
            .finish()
    }
}

impl PublicSuffixFile {
    /// Reads the file for the first time, which must succeed.
    pub fn open(policy: PublicSuffixPolicy) -> Result<Self, PublicSuffixError> {
        let seen = stamp(&policy.file);
        let list = Arc::new(PublicSuffixList::load(&policy)?);
        Ok(Self {
            policy,
            loaded: Mutex::new(Loaded {
                list,
                seen,
                error: None,
            }),
        })
    }

    /// The list of the file as it is now, or the last good one.
    pub fn current(&self) -> Arc<PublicSuffixList> {
        let mut loaded = self.loaded.lock();
        // Taken before reading: a change made meanwhile is seen next time.
        let now = stamp(&self.policy.file);
        if now != loaded.seen {
            loaded.seen = now;
            match PublicSuffixList::load(&self.policy) {
                Ok(list) => {
                    loaded.list = Arc::new(list);
                    loaded.error = None;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "keeping the previous public-suffix list");
                    loaded.error = Some(e);
                }
            }
        }
        Arc::clone(&loaded.list)
    }

    /// Why the file as it is now is not the list in use.
    pub fn last_error(&self) -> Option<PublicSuffixError> {
        self.loaded.lock().error.clone()
    }
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, PublicSuffixError> {
    use std::io::Read;
    let io = |e: std::io::Error| PublicSuffixError::Io {
        path: crate::escape::visible(&path.display().to_string(), 200),
        detail: e.kind().to_string(),
    };
    let f = std::fs::File::open(path).map_err(io)?;
    let mut buf = Vec::new();
    f.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
        return Err(PublicSuffixError::TooLarge(max));
    }
    Ok(buf)
}
