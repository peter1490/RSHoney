//! The manifest: a serde description of the immutable base layer (YAML or JSON).
//!
//! ```yaml
//! rules: { flavor: unix, case_sensitive: true, dotdot: physical, ... }
//! defaults: { file_mode: "0644", dir_mode: "0755", ... }
//! entries:
//!   - { path: /etc/passwd, type: file, content: { inline: "root:x:0:0:root:/root:/bin/bash\n" } }
//!   - path: /var/www/html/wp-config.php
//!     type: file
//!     content: { generated: { provider: wp-config, params: { db: wordpress } } }
//!     honeytoken: { id: ht-wpconfig, kind: db_password }
//!   - { path: /bin/sh, type: symlink, target: dash }
//! ```
//!
//! Missing parent directories are created with the directory defaults. An explicit entry for
//! a directory that was created implicitly sets its metadata.

use serde::{Deserialize, Serialize};

use crate::meta::{Attributes, Mode, SecurityFormat};
use crate::path::PathRules;
use crate::store::Sha256;
use crate::timestamp::Timestamp;

/// Root of a manifest document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Path syntax and naming rules of the filesystem.
    pub rules: PathRules,
    /// Metadata applied where an entry does not say otherwise.
    pub defaults: Defaults,
    /// Files, directories and symbolic links of the base layer.
    #[serde(default)]
    pub entries: Vec<EntrySpec>,
}

/// Metadata applied where an entry does not say otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// Mode of files.
    pub file_mode: Mode,
    /// Mode of directories, including implicit parents.
    pub dir_mode: Mode,
    /// Mode of symbolic links.
    pub symlink_mode: Mode,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Owner name.
    #[serde(default)]
    pub owner: Option<String>,
    /// Group name.
    #[serde(default)]
    pub group: Option<String>,
    /// Windows attributes of files.
    #[serde(default)]
    pub file_attributes: Attributes,
    /// Windows attributes of directories.
    #[serde(default)]
    pub dir_attributes: Attributes,
    /// Modification time of entries without one; other times default to the entry's mtime.
    pub mtime: Timestamp,
    /// Size reported for directories (for example 4096 on ext4, 0 on NTFS).
    pub dir_size: u64,
    /// Inode number of the root; other entries are numbered upward in manifest order unless
    /// they give one.
    pub first_inode: u64,
}

/// Kind of a manifest entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link (needs `target`).
    Symlink,
    /// Hard link (needs `target`: the absolute path of a file entry listed earlier). The
    /// link shares the file's content, metadata, streams and honeytoken flag; it takes no
    /// content or metadata of its own.
    Hardlink,
}

/// One entry of the base layer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySpec {
    /// Absolute path in the flavour's syntax (`/etc/passwd`, `C:\Windows\win.ini`).
    pub path: String,
    /// Kind of entry, written `type`.
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    /// File content; an absent content is an empty file.
    #[serde(default)]
    pub content: Option<ContentSpec>,
    /// Symbolic-link target, stored as written.
    #[serde(default)]
    pub target: Option<String>,
    /// Mode override.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// Numeric owner override.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Numeric group override.
    #[serde(default)]
    pub gid: Option<u32>,
    /// Owner name override.
    #[serde(default)]
    pub owner: Option<String>,
    /// Group name override.
    #[serde(default)]
    pub group: Option<String>,
    /// Windows attributes override.
    #[serde(default)]
    pub attributes: Option<Attributes>,
    /// Modification time (default: [`Defaults::mtime`]).
    #[serde(default)]
    pub mtime: Option<Timestamp>,
    /// Access time (default: the entry's mtime).
    #[serde(default)]
    pub atime: Option<Timestamp>,
    /// Change time (default: the entry's mtime).
    #[serde(default)]
    pub ctime: Option<Timestamp>,
    /// Creation time (default: the entry's mtime).
    #[serde(default)]
    pub btime: Option<Timestamp>,
    /// Inode number override (default: next in manifest order).
    #[serde(default)]
    pub inode: Option<u64>,
    /// Explicit 8.3 short name (otherwise generated when the rules enable short names).
    #[serde(default)]
    pub short_name: Option<String>,
    /// Directory size override.
    #[serde(default)]
    pub size: Option<u64>,
    /// Marks the file as a honeytoken: every read is reported.
    #[serde(default)]
    pub honeytoken: Option<HoneytokenSpec>,
    /// Named alternate data streams of a file (Windows rules with `alternate_streams`),
    /// for example a `Zone.Identifier`. Content must be `inline` or `inline_base64`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamSpec>,
    /// Access-control data the entry starts with, returned by [`crate::Vfs::security`].
    /// The filesystem stores it without interpreting it: permission checks use `mode` and
    /// `attributes`, and entries actors create below have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecuritySpec>,
}

/// Access-control data of a manifest entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySpec {
    /// Encoding of the bytes.
    pub format: SecurityFormat,
    /// The bytes (base64, standard alphabet, padded). They must pass
    /// [`crate::SecurityDescriptor::well_formed`] and be at most 64 KiB.
    pub data_base64: String,
}

/// A named alternate data stream of a base file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSpec {
    /// Stream name, without the `:` and `:$DATA` parts.
    pub name: String,
    /// The stream's bytes (`inline` or `inline_base64`).
    pub content: ContentSpec,
}

/// Where a file's bytes come from. Written as a map with exactly one key:
/// `{ inline: "text" }`, `{ inline_base64: "..." }`,
/// `{ blob: { sha256: "...", size: 123 } }` or
/// `{ generated: { provider: name, params: {...} } }`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ContentRepr", into = "ContentRepr")]
pub enum ContentSpec {
    /// UTF-8 text.
    Inline(String),
    /// Arbitrary bytes, base64 (standard alphabet, padded).
    InlineBase64(String),
    /// A blob in the [`crate::BlobStore`]; `size` is what `stat` reports before the blob is
    /// fetched and must match it.
    Blob {
        /// Digest of the blob.
        sha256: Sha256,
        /// Size of the blob in bytes.
        size: u64,
    },
    /// Produced on first access by the named [`crate::ContentProvider`].
    Generated {
        /// Name the provider was registered under on the [`crate::VfsBuilder`].
        provider: String,
        /// Passed to the provider unchanged.
        params: serde_json::Value,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlobRepr {
    sha256: Sha256,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneratedRepr {
    provider: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentRepr {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob: Option<BlobRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated: Option<GeneratedRepr>,
}

impl TryFrom<ContentRepr> for ContentSpec {
    type Error = String;

    fn try_from(r: ContentRepr) -> Result<Self, String> {
        match (r.inline, r.inline_base64, r.blob, r.generated) {
            (Some(s), None, None, None) => Ok(ContentSpec::Inline(s)),
            (None, Some(s), None, None) => Ok(ContentSpec::InlineBase64(s)),
            (None, None, Some(b), None) => Ok(ContentSpec::Blob {
                sha256: b.sha256,
                size: b.size,
            }),
            (None, None, None, Some(g)) => Ok(ContentSpec::Generated {
                provider: g.provider,
                params: g.params,
            }),
            _ => Err("content needs exactly one of inline, inline_base64, blob, generated".into()),
        }
    }
}

impl From<ContentSpec> for ContentRepr {
    fn from(c: ContentSpec) -> Self {
        match c {
            ContentSpec::Inline(s) => ContentRepr {
                inline: Some(s),
                ..Default::default()
            },
            ContentSpec::InlineBase64(s) => ContentRepr {
                inline_base64: Some(s),
                ..Default::default()
            },
            ContentSpec::Blob { sha256, size } => ContentRepr {
                blob: Some(BlobRepr { sha256, size }),
                ..Default::default()
            },
            ContentSpec::Generated { provider, params } => ContentRepr {
                generated: Some(GeneratedRepr { provider, params }),
                ..Default::default()
            },
        }
    }
}

/// Honeytoken flag of a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneytokenSpec {
    /// Identifier the honeytoken manager knows the planted secret by.
    pub id: String,
    /// Kind of secret, copied into read events (for example `db_password`).
    #[serde(default)]
    pub kind: Option<String>,
}

/// A manifest that could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// The document is not valid YAML or JSON for the manifest schema.
    #[error("manifest syntax: {0}")]
    Syntax(String),
    /// The path rules are inconsistent.
    #[error("invalid rules: {0}")]
    Rules(String),
    /// An entry path is invalid under the rules.
    #[error("invalid path {path:?}: {reason}")]
    Path {
        /// The path as written.
        path: String,
        /// Why it is invalid.
        reason: String,
    },
    /// Two entries name the same path.
    #[error("duplicate entry {0:?} (names may collide case-insensitively)")]
    Duplicate(String),
    /// An entry lies under a file or symbolic link.
    #[error("parent of {0:?} is not a directory")]
    ParentNotDirectory(String),
    /// An entry is inconsistent (for example a symbolic link without target).
    #[error("entry {path:?}: {reason}")]
    Entry {
        /// The path as written.
        path: String,
        /// What is wrong.
        reason: String,
    },
}

impl Manifest {
    /// Parses a YAML document.
    pub fn from_yaml(text: &str) -> Result<Self, ManifestError> {
        serde_yaml_ng::from_str(text).map_err(|e| ManifestError::Syntax(e.to_string()))
    }

    /// Parses a JSON document.
    pub fn from_json(text: &str) -> Result<Self, ManifestError> {
        serde_json::from_str(text).map_err(|e| ManifestError::Syntax(e.to_string()))
    }
}
