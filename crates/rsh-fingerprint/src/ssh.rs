//! SSH: `SSH_MSG_KEXINIT` parsing, HASSH (client) and hasshServer (salesforce/hassh,
//! BSD-3-Clause).
//!
//! * `hasshAlgorithms` = `kex;encryption_c2s;mac_c2s;compression_c2s`, HASSH = MD5 of it;
//! * `hasshServerAlgorithms` = `kex;encryption_s2c;mac_s2c;compression_s2c`, hasshServer =
//!   MD5 of it.
//!
//! The MD5 is taken over the name-list bytes exactly as received (they are ASCII for every
//! conforming implementation); the strings in the results are lossy UTF-8 for display.

use serde::{Deserialize, Serialize};

use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::md5_hex;
use crate::reader::Reader;

/// `SSH_MSG_KEXINIT`.
pub const MSG_KEXINIT: u8 = 20;

/// Bounds for SSH parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshLimits {
    /// Largest binary packet accepted (RFC 4253 requires at least 35000 to be supported).
    pub max_packet_len: usize,
    /// Longest identification line (RFC 4253: 255 including CR LF).
    pub max_banner_line: usize,
    /// Lines a server may send before its identification string.
    pub max_preamble_lines: usize,
}

impl Default for SshLimits {
    fn default() -> Self {
        Self {
            max_packet_len: 256 * 1024,
            max_banner_line: 8 * 1024,
            max_preamble_lines: 64,
        }
    }
}

/// A parsed KEXINIT. Name-lists are kept as raw bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KexInit {
    /// 16-byte cookie.
    pub cookie: Vec<u8>,
    /// kex_algorithms.
    pub kex_algorithms: Vec<u8>,
    /// server_host_key_algorithms.
    pub server_host_key_algorithms: Vec<u8>,
    /// encryption_algorithms_client_to_server.
    pub encryption_c2s: Vec<u8>,
    /// encryption_algorithms_server_to_client.
    pub encryption_s2c: Vec<u8>,
    /// mac_algorithms_client_to_server.
    pub mac_c2s: Vec<u8>,
    /// mac_algorithms_server_to_client.
    pub mac_s2c: Vec<u8>,
    /// compression_algorithms_client_to_server.
    pub compression_c2s: Vec<u8>,
    /// compression_algorithms_server_to_client.
    pub compression_s2c: Vec<u8>,
    /// languages_client_to_server.
    pub languages_c2s: Vec<u8>,
    /// languages_server_to_client.
    pub languages_s2c: Vec<u8>,
    /// first_kex_packet_follows.
    pub first_kex_packet_follows: bool,
    /// Reserved uint32 (should be 0).
    pub reserved: u32,
    /// The payload ended before all fields; later name-lists are empty.
    pub truncated: bool,
}

/// A HASSH-style result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hassh {
    /// The `;`-separated algorithm string (lossy UTF-8).
    pub algorithms: String,
    /// MD5 of the algorithm bytes.
    pub hash: String,
}

impl KexInit {
    /// Parses a KEXINIT payload starting with the message number 20.
    pub fn parse_payload(payload: &[u8]) -> Result<Self, FingerprintError> {
        let mut r = Reader::new(payload);
        let msg = r
            .u8()
            .ok_or(FingerprintError::Truncated("message number"))?;
        if msg != MSG_KEXINIT {
            return Err(FingerprintError::Malformed(format!(
                "SSH message {msg}, expected KEXINIT (20)"
            )));
        }
        let cookie = r
            .take(16)
            .ok_or(FingerprintError::Truncated("KEXINIT cookie"))?
            .to_vec();
        let mut lists: Vec<Vec<u8>> = Vec::with_capacity(10);
        let mut truncated = false;
        for _ in 0..10 {
            let Some(len) = r.u32() else {
                truncated = true;
                break;
            };
            let want = usize::try_from(len).unwrap_or(usize::MAX);
            let got = r.take_up_to(want);
            lists.push(got.to_vec());
            if got.len() < want {
                truncated = true;
                break;
            }
        }
        lists.resize(10, Vec::new());
        let first_kex_packet_follows = match r.u8() {
            Some(b) => b != 0,
            None => {
                truncated = true;
                false
            }
        };
        let reserved = r.u32().unwrap_or_else(|| {
            truncated = true;
            0
        });
        let mut it = lists.into_iter();
        let mut next = || it.next().unwrap_or_default();
        Ok(Self {
            cookie,
            kex_algorithms: next(),
            server_host_key_algorithms: next(),
            encryption_c2s: next(),
            encryption_s2c: next(),
            mac_c2s: next(),
            mac_s2c: next(),
            compression_c2s: next(),
            compression_s2c: next(),
            languages_c2s: next(),
            languages_s2c: next(),
            first_kex_packet_follows,
            reserved,
            truncated,
        })
    }

    /// Parses an unencrypted binary packet (`uint32 packet_length`, `byte padding_length`,
    /// payload, padding) carrying a KEXINIT.
    pub fn parse_packet(packet: &[u8], limits: &SshLimits) -> Result<Self, FingerprintError> {
        let mut r = Reader::new(packet);
        let plen = r
            .u32()
            .ok_or(FingerprintError::Truncated("packet_length"))?;
        let plen = usize::try_from(plen).unwrap_or(usize::MAX);
        if plen > limits.max_packet_len {
            return Err(FingerprintError::LimitExceeded("SSH packet length"));
        }
        let pad = usize::from(
            r.u8()
                .ok_or(FingerprintError::Truncated("padding_length"))?,
        );
        let body_len = plen.saturating_sub(1).saturating_sub(pad);
        let payload = r.take_up_to(body_len);
        let mut k = Self::parse_payload(payload)?;
        if payload.len() < body_len {
            k.truncated = true;
        }
        Ok(k)
    }

    /// Parses either a payload (first byte 20) or a binary packet.
    pub fn parse(bytes: &[u8]) -> Result<Self, FingerprintError> {
        match bytes.first() {
            Some(&MSG_KEXINIT) => Self::parse_payload(bytes),
            Some(_) => Self::parse_packet(bytes, &SshLimits::default()),
            None => Err(FingerprintError::Truncated("empty input")),
        }
    }

    fn joined(parts: [&[u8]; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                out.push(b';');
            }
            out.extend_from_slice(p);
        }
        out
    }

    /// HASSH (client view: client-to-server lists).
    pub fn hassh(&self) -> Hassh {
        let raw = Self::joined([
            &self.kex_algorithms,
            &self.encryption_c2s,
            &self.mac_c2s,
            &self.compression_c2s,
        ]);
        Hassh {
            algorithms: String::from_utf8_lossy(&raw).into_owned(),
            hash: md5_hex(&raw),
        }
    }

    /// hasshServer (server view: server-to-client lists).
    pub fn hassh_server(&self) -> Hassh {
        let raw = Self::joined([
            &self.kex_algorithms,
            &self.encryption_s2c,
            &self.mac_s2c,
            &self.compression_s2c,
        ]);
        Hassh {
            algorithms: String::from_utf8_lossy(&raw).into_owned(),
            hash: md5_hex(&raw),
        }
    }
}

/// The start of one direction of an SSH connection: identification line and first KEXINIT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshStreamStart {
    /// Lines received before the identification string (servers only, RFC 4253 §4.2).
    pub preamble: Vec<String>,
    /// The `SSH-…` identification string without CR LF (lossy UTF-8).
    pub identification: String,
    /// The first KEXINIT, if it was in the bytes given.
    pub kexinit: Option<KexInit>,
}

/// Parses the first bytes of one direction of an SSH TCP stream: optional preamble lines,
/// the identification string, then the first binary packet (expected to be KEXINIT).
pub fn parse_stream_start(
    stream: &[u8],
    limits: &SshLimits,
) -> Result<SshStreamStart, FingerprintError> {
    let mut pos = 0usize;
    let mut preamble = Vec::new();
    let identification = loop {
        let rest = stream.get(pos..).unwrap_or(&[]);
        if rest.is_empty() {
            return Err(FingerprintError::NotFound("SSH identification string"));
        }
        let window = rest
            .get(..rest.len().min(limits.max_banner_line))
            .unwrap_or(rest);
        let Some(nl) = window.iter().position(|b| *b == b'\n') else {
            return Err(FingerprintError::Truncated("identification line"));
        };
        let line = window.get(..nl).unwrap_or(&[]);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        pos = pos.saturating_add(nl).saturating_add(1);
        if line.starts_with(b"SSH-") {
            break String::from_utf8_lossy(line).into_owned();
        }
        if preamble.len() >= limits.max_preamble_lines {
            return Err(FingerprintError::LimitExceeded("SSH preamble lines"));
        }
        preamble.push(String::from_utf8_lossy(line).into_owned());
    };
    let rest = stream.get(pos..).unwrap_or(&[]);
    let kexinit = if rest.is_empty() {
        None
    } else {
        Some(KexInit::parse_packet(rest, limits)?)
    };
    Ok(SshStreamStart {
        preamble,
        identification,
        kexinit,
    })
}

/// HASSH as a uniform [`Fingerprint`] (details: `identification` when known, `truncated`).
pub fn hassh_fingerprint(k: &KexInit, identification: Option<&str>) -> Fingerprint {
    let h = k.hassh();
    Fingerprint::new(FingerprintKind::Hassh, h.hash, Some(h.algorithms))
        .with_detail("identification", identification)
        .with_detail(
            "server_host_key_algorithms",
            String::from_utf8_lossy(&k.server_host_key_algorithms).into_owned(),
        )
        .with_detail("truncated", k.truncated)
}

/// hasshServer as a uniform [`Fingerprint`].
pub fn hassh_server_fingerprint(k: &KexInit, identification: Option<&str>) -> Fingerprint {
    let h = k.hassh_server();
    Fingerprint::new(FingerprintKind::HasshServer, h.hash, Some(h.algorithms))
        .with_detail("identification", identification)
        .with_detail(
            "server_host_key_algorithms",
            String::from_utf8_lossy(&k.server_host_key_algorithms).into_owned(),
        )
        .with_detail("truncated", k.truncated)
}

/// Builds a KEXINIT payload (message number included). Used by tests and lab tooling.
pub fn build_kexinit_payload(
    cookie: &[u8; 16],
    lists: &[&[u8]; 10],
    first_kex_follows: bool,
) -> Vec<u8> {
    let mut v = vec![MSG_KEXINIT];
    v.extend_from_slice(cookie);
    for l in lists {
        v.extend_from_slice(&u32::try_from(l.len()).unwrap_or(u32::MAX).to_be_bytes());
        v.extend_from_slice(l);
    }
    v.push(u8::from(first_kex_follows));
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

/// Wraps a payload in an unencrypted binary packet with RFC 4253 padding (block size 8, at
/// least 4 padding bytes, zero-filled).
pub fn build_packet(payload: &[u8]) -> Vec<u8> {
    let base = payload.len().saturating_add(5);
    let mut pad = 8 - (base % 8);
    if pad < 4 {
        pad += 8;
    }
    let plen = payload.len().saturating_add(pad).saturating_add(1);
    let mut v = Vec::with_capacity(plen.saturating_add(4));
    v.extend_from_slice(&u32::try_from(plen).unwrap_or(u32::MAX).to_be_bytes());
    v.push(u8::try_from(pad).unwrap_or(4));
    v.extend_from_slice(payload);
    v.resize(v.len().saturating_add(pad), 0);
    v
}
