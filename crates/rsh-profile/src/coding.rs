//! Content codings applied to rendered bodies (`body.encode`, FORMAT.md §4.3).
//!
//! Every attacker-visible parameter (level, gzip header fields) comes from the profile. The
//! compressed bytes are those of `miniz_oxide`'s DEFLATE encoder, which do not match zlib's
//! byte for byte; the decoded content does.

use crate::spec::{ContentCodingSpec, DeflateSpec, GzipSpec};

/// Highest level the encoder accepts.
pub(crate) const MAX_LEVEL: u8 = 10;

/// A compiled content coding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Coding {
    Gzip {
        level: u8,
        mtime: u32,
        xfl: u8,
        os: u8,
        name: Option<Vec<u8>>,
    },
    Deflate {
        level: u8,
        zlib: bool,
    },
}

impl Coding {
    /// Validates a specification.
    pub(crate) fn compile(spec: &ContentCodingSpec) -> Result<Self, String> {
        match spec {
            ContentCodingSpec::Gzip(GzipSpec {
                level,
                mtime,
                xfl,
                os,
                name,
            }) => {
                if *level > MAX_LEVEL {
                    return Err(format!("gzip level {level} is above {MAX_LEVEL}"));
                }
                let name = name.as_ref().map(|n| n.as_bytes().to_vec());
                if name.as_ref().is_some_and(|n| n.contains(&0)) {
                    return Err("gzip `name` contains a NUL byte".into());
                }
                Ok(Coding::Gzip {
                    level: *level,
                    mtime: *mtime,
                    xfl: *xfl,
                    os: *os,
                    name,
                })
            }
            ContentCodingSpec::Deflate(DeflateSpec { level, zlib }) => {
                if *level > MAX_LEVEL {
                    return Err(format!("deflate level {level} is above {MAX_LEVEL}"));
                }
                Ok(Coding::Deflate {
                    level: *level,
                    zlib: *zlib,
                })
            }
        }
    }

    /// Encodes `data`.
    pub(crate) fn encode(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Coding::Deflate { level, zlib: true } => {
                miniz_oxide::deflate::compress_to_vec_zlib(data, *level)
            }
            Coding::Deflate { level, zlib: false } => {
                miniz_oxide::deflate::compress_to_vec(data, *level)
            }
            Coding::Gzip {
                level,
                mtime,
                xfl,
                os,
                name,
            } => {
                let deflated = miniz_oxide::deflate::compress_to_vec(data, *level);
                let name_len = name.as_ref().map_or(0, |n| n.len().saturating_add(1));
                let mut out =
                    Vec::with_capacity(deflated.len().saturating_add(18).saturating_add(name_len));
                let flags: u8 = if name.is_some() { 0x08 } else { 0 };
                out.extend_from_slice(&[0x1f, 0x8b, 0x08, flags]);
                out.extend_from_slice(&mtime.to_le_bytes());
                out.push(*xfl);
                out.push(*os);
                if let Some(n) = name {
                    out.extend_from_slice(n);
                    out.push(0);
                }
                out.extend_from_slice(&deflated);
                out.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
                // ISIZE is the input size modulo 2^32 (RFC 1952 §2.3.1).
                let isize = (data.len() as u64 & 0xFFFF_FFFF) as u32;
                out.extend_from_slice(&isize.to_le_bytes());
                out
            }
        }
    }
}
