//! File metadata and the views returned by `stat` and `list`.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::timestamp::Timestamp;

/// Kind of a filesystem entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileType {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
}

/// Windows attribute bits, using the documented `FILE_ATTRIBUTE_*` values of the Win32 API.
pub mod attr {
    /// `FILE_ATTRIBUTE_READONLY`.
    pub const READONLY: u32 = 0x0000_0001;
    /// `FILE_ATTRIBUTE_HIDDEN`.
    pub const HIDDEN: u32 = 0x0000_0002;
    /// `FILE_ATTRIBUTE_SYSTEM`.
    pub const SYSTEM: u32 = 0x0000_0004;
    /// `FILE_ATTRIBUTE_DIRECTORY`.
    pub const DIRECTORY: u32 = 0x0000_0010;
    /// `FILE_ATTRIBUTE_ARCHIVE`.
    pub const ARCHIVE: u32 = 0x0000_0020;
    /// `FILE_ATTRIBUTE_NORMAL`.
    pub const NORMAL: u32 = 0x0000_0080;
    /// `FILE_ATTRIBUTE_TEMPORARY`.
    pub const TEMPORARY: u32 = 0x0000_0100;
    /// `FILE_ATTRIBUTE_SPARSE_FILE`.
    pub const SPARSE_FILE: u32 = 0x0000_0200;
    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    pub const REPARSE_POINT: u32 = 0x0000_0400;
    /// `FILE_ATTRIBUTE_COMPRESSED`.
    pub const COMPRESSED: u32 = 0x0000_0800;
    /// `FILE_ATTRIBUTE_OFFLINE`.
    pub const OFFLINE: u32 = 0x0000_1000;
    /// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
    pub const NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
    /// `FILE_ATTRIBUTE_ENCRYPTED`.
    pub const ENCRYPTED: u32 = 0x0000_4000;

    /// Name of each bit as written in manifests.
    pub const NAMES: &[(&str, u32)] = &[
        ("readonly", READONLY),
        ("hidden", HIDDEN),
        ("system", SYSTEM),
        ("directory", DIRECTORY),
        ("archive", ARCHIVE),
        ("normal", NORMAL),
        ("temporary", TEMPORARY),
        ("sparse_file", SPARSE_FILE),
        ("reparse_point", REPARSE_POINT),
        ("compressed", COMPRESSED),
        ("offline", OFFLINE),
        ("not_content_indexed", NOT_CONTENT_INDEXED),
        ("encrypted", ENCRYPTED),
    ];
}

/// Unix permission bits (including set-user-ID, set-group-ID and sticky) as stored.
///
/// In manifests a mode is written as an octal string (`"0755"`, `"0o1777"`) or an integer
/// taken as is. Serialised as an octal string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mode(pub u32);

impl Mode {
    /// Mask of the bits a mode may carry.
    pub const MASK: u32 = 0o7777;
    /// The sticky bit.
    pub const STICKY: u32 = 0o1000;
}

impl Serialize for Mode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{:04o}", self.0))
    }
}

impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Mode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an octal mode string such as \"0755\" or an integer")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Mode, E> {
                u32::try_from(v)
                    .ok()
                    .filter(|m| *m <= Mode::MASK)
                    .map(Mode)
                    .ok_or_else(|| E::custom("mode out of range"))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Mode, E> {
                u64::try_from(v)
                    .map_err(|_| E::custom("negative mode"))
                    .and_then(|v| self.visit_u64(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Mode, E> {
                let digits = v.strip_prefix("0o").unwrap_or(v);
                u32::from_str_radix(digits, 8)
                    .ok()
                    .filter(|m| *m <= Mode::MASK)
                    .map(Mode)
                    .ok_or_else(|| E::custom("invalid octal mode"))
            }
        }
        d.deserialize_any(V)
    }
}

/// Windows attribute bits. In manifests: an integer or a list of names from
/// [`attr::NAMES`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct Attributes(pub u32);

impl<'de> Deserialize<'de> for Attributes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bits(u32),
            Names(Vec<String>),
        }
        match Repr::deserialize(d)? {
            Repr::Bits(b) => Ok(Attributes(b)),
            Repr::Names(names) => {
                let mut bits = 0u32;
                for n in names {
                    let bit = attr::NAMES
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(&n))
                        .map(|(_, b)| *b)
                        .ok_or_else(|| de::Error::custom(format!("unknown attribute {n:?}")))?;
                    bits |= bit;
                }
                Ok(Attributes(bits))
            }
        }
    }
}

/// Metadata of one entry. Both flavours carry every field; each flavour's callers read the
/// fields that make sense to them (mode and ids for Unix, attributes and short names for
/// Windows).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Unix permission bits.
    pub mode: Mode,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Owner name as listings show it (Unix user name, Windows account), when known.
    pub owner: Option<String>,
    /// Group name as listings show it, when known.
    pub group: Option<String>,
    /// Windows attribute bits (without `DIRECTORY`, which [`Stat::file_type`] carries).
    pub attributes: Attributes,
    /// Last access time.
    pub atime: Timestamp,
    /// Last modification time.
    pub mtime: Timestamp,
    /// Status-change time (Unix) or change time (NTFS).
    pub ctime: Timestamp,
    /// Creation time.
    pub btime: Timestamp,
    /// Inode number or file index.
    pub inode: u64,
    /// 8.3 short name, when the persona uses them and the long name is not already one.
    pub short_name: Option<String>,
    /// Access-control data the filesystem stores without interpreting it (a Windows
    /// security descriptor, a POSIX ACL); permission checks use `mode` and `attributes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityDescriptor>,
    /// The actor that stored `security`: in a shared world it counts against that actor's
    /// share ([`crate::Limits::max_security_bytes_per_actor`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_by: Option<String>,
}

impl Metadata {
    /// The stored access-control data when it is in `format`.
    pub fn security_in(&self, format: SecurityFormat) -> Option<&[u8]> {
        self.security
            .as_ref()
            .filter(|s| s.format == format)
            .map(|s| s.data.as_slice())
    }
}

/// Encoding of opaque access-control data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityFormat {
    /// A self-relative `SECURITY_DESCRIPTOR` (MS-DTYP 2.4.6), as SMB carries it.
    WindowsSelfRelative,
    /// The `system.posix_acl_access` extended-attribute encoding.
    PosixAclXattr,
}

/// Opaque access-control data of one entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityDescriptor {
    /// How `data` is encoded.
    pub format: SecurityFormat,
    /// The bytes as the client sent them.
    pub data: Vec<u8>,
}

impl SecurityDescriptor {
    /// Checks the fixed header of the encoding: revision 1 and room for the 20-byte header
    /// of a self-relative descriptor; version 2 and whole 8-byte entries after the 4-byte
    /// header of a POSIX ACL.
    pub fn well_formed(&self) -> bool {
        match self.format {
            SecurityFormat::WindowsSelfRelative => {
                self.data.len() >= 20 && self.data.first() == Some(&1)
            }
            SecurityFormat::PosixAclXattr => {
                self.data.len() >= 4
                    && self.data.get(..4) == Some(&[2, 0, 0, 0][..])
                    && (self.data.len() - 4).is_multiple_of(8)
            }
        }
    }
}

/// Result of `stat` or one entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stat {
    /// Canonical path in the flavour's syntax.
    pub path: String,
    /// Display name (empty for the root).
    pub name: String,
    /// Kind of entry (symbolic links are reported as such when not followed).
    pub file_type: FileType,
    /// Content length for files, the descriptor's directory size for directories, target
    /// length for symbolic links.
    pub size: u64,
    /// Link count: 1 for files and links, per [`crate::DirLinkCount`] for directories.
    pub nlink: u64,
    /// Allocated size in 512-byte units, from the descriptor's block size.
    pub blocks: u64,
    /// Preferred I/O block size, from the descriptor.
    pub block_size: u64,
    /// Owner, permissions, attributes and times.
    pub meta: Metadata,
    /// Target of a symbolic link, as stored.
    pub symlink_target: Option<String>,
}

/// One entry of a directory listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Name as stored (case preserved).
    pub name: String,
    /// Metadata of the entry itself (symbolic links are not followed).
    pub stat: Stat,
}

/// Identity under which an operation runs, for permission checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Creds {
    /// Effective user id; 0 bypasses permission checks.
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
    /// Supplementary groups.
    #[serde(default)]
    pub groups: Vec<u32>,
    /// User and group names recorded on entries this identity creates.
    pub user_name: Option<String>,
    /// Group name recorded on entries this identity creates.
    pub group_name: Option<String>,
}

impl Creds {
    pub(crate) fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }

    pub(crate) fn is_root(&self) -> bool {
        self.uid == 0
    }
}

/// Who performs an operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// Actor (cluster) identifier assigned by the farm. Keys the private overlay.
    pub id: String,
    /// Session the operation belongs to, copied into events.
    pub session_id: Option<String>,
    /// Identity for Unix permission checks. `None` disables permission checks (an engine
    /// that does its own access control, or a privileged context).
    pub creds: Option<Creds>,
}

impl Actor {
    /// An actor without permission checks.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            session_id: None,
            creds: None,
        }
    }

    /// Sets the session identifier.
    pub fn with_session(mut self, session: impl Into<String>) -> Self {
        self.session_id = Some(session.into());
        self
    }

    /// Sets the identity used for permission checks.
    pub fn with_creds(mut self, creds: Creds) -> Self {
        self.creds = Some(creds);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_forms() {
        let m: Mode = serde_json::from_str("\"0755\"").unwrap_or_default();
        assert_eq!(m.0, 0o755);
        let m: Mode = serde_json::from_str("\"0o1777\"").unwrap_or_default();
        assert_eq!(m.0, 0o1777);
        let m: Mode = serde_json::from_str("493").unwrap_or_default();
        assert_eq!(m.0, 0o755);
        assert!(serde_json::from_str::<Mode>("\"9\"").is_err());
        assert!(serde_json::from_str::<Mode>("\"77777\"").is_err());
        assert_eq!(
            serde_json::to_string(&Mode(0o644)).unwrap_or_default(),
            "\"0644\""
        );
    }

    #[test]
    fn attribute_forms() {
        let a: Attributes = serde_json::from_str("[\"hidden\", \"SYSTEM\"]").unwrap_or_default();
        assert_eq!(a.0, attr::HIDDEN | attr::SYSTEM);
        let a: Attributes = serde_json::from_str("32").unwrap_or_default();
        assert_eq!(a.0, attr::ARCHIVE);
        assert!(serde_json::from_str::<Attributes>("[\"bogus\"]").is_err());
    }
}
