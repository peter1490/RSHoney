//! Describes captured server bytes: records, plaintext handshake messages, the ServerHello
//! (version, cipher, extensions in order, ALPN, key share), certificates and alerts. Used by
//! tests and by the lab to compare a decoy with its reference system.
//!
//! JA3S and JA4S strings are computed from the public descriptions of those formats; they
//! have not been cross-checked against the reference tools here.

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::codec::{Reader, u16_list};
use crate::codes::{AlertDescription, CipherSuite, NamedGroup, ProtocolVersion, content, ext, hs};
use crate::hello::RawExtension;
use crate::hexser;

/// One record header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSummary {
    /// Content type (20 CCS, 21 alert, 22 handshake, 23 application data).
    pub content_type: u8,
    /// Record-header version.
    pub version: ProtocolVersion,
    /// Body length.
    pub length: usize,
    /// Whether the record is protected (after the server's CCS, or after a TLS 1.3
    /// ServerHello).
    pub encrypted: bool,
}

/// An alert seen in plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    /// 1 = warning, 2 = fatal.
    pub level: u8,
    /// Alert description.
    pub description: AlertDescription,
}

/// A parsed ServerHello (or HelloRetryRequest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHelloSummary {
    /// `ServerHello.legacy_version`.
    pub legacy_version: ProtocolVersion,
    /// From `supported_versions` when present, otherwise the legacy version.
    pub selected_version: ProtocolVersion,
    /// `ServerHello.random`.
    #[serde(with = "hexser::bytes")]
    pub random: Vec<u8>,
    /// `ServerHello.legacy_session_id_echo`.
    #[serde(with = "hexser::bytes")]
    pub session_id: Vec<u8>,
    /// Selected cipher suite.
    pub cipher_suite: CipherSuite,
    /// Selected compression method.
    pub compression: u8,
    /// Whether an extensions block was present at all (even empty).
    pub has_extension_block: bool,
    /// Extensions in wire order.
    pub extensions: Vec<RawExtension>,
    /// Selected ALPN protocol, if visible in the ServerHello.
    pub alpn: Option<String>,
    /// TLS 1.3 key-share (or HRR requested) group.
    pub key_share_group: Option<NamedGroup>,
    /// Whether the random is the HelloRetryRequest marker.
    pub hello_retry_request: bool,
    /// `DOWNGRD\x01` / `DOWNGRD\x00` sentinel in the random, if present.
    pub downgrade_sentinel: Option<u8>,
}

/// Everything readable in a server's bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightDescription {
    /// Every record header, in order.
    pub records: Vec<RecordSummary>,
    /// Plaintext handshake message types, in order.
    pub handshake_types: Vec<u8>,
    /// The first ServerHello, parsed.
    pub server_hello: Option<ServerHelloSummary>,
    /// Certificates of a plaintext (TLS ≤ 1.2) Certificate message.
    #[serde(with = "hexser::bytes_list")]
    pub certificates: Vec<Vec<u8>>,
    /// Plaintext alerts, in order.
    pub alerts: Vec<AlertSummary>,
    /// Problems found while parsing (truncation, malformed message).
    pub problems: Vec<String>,
}

impl ServerHelloSummary {
    /// Parses a ServerHello body (without the handshake header).
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let legacy = r.u16()?;
        let random = r.take(32)?.to_vec();
        let session_id = r.vec8()?.to_vec();
        let suite = r.u16()?;
        let compression = r.u8()?;
        let mut sh = ServerHelloSummary {
            legacy_version: ProtocolVersion(legacy),
            selected_version: ProtocolVersion(legacy),
            hello_retry_request: random == crate::tls13::HRR_RANDOM,
            downgrade_sentinel: match random.get(24..) {
                Some(b"DOWNGRD\x01") => Some(1),
                Some(b"DOWNGRD\x00") => Some(0),
                _ => None,
            },
            random,
            session_id,
            cipher_suite: CipherSuite(suite),
            compression,
            has_extension_block: false,
            extensions: Vec::new(),
            alpn: None,
            key_share_group: None,
        };
        if r.is_empty() {
            return Some(sh);
        }
        sh.has_extension_block = true;
        let mut er = Reader::new(r.vec16()?);
        while !er.is_empty() {
            let t = er.u16()?;
            let data = er.vec16()?;
            let mut dr = Reader::new(data);
            match t {
                ext::SUPPORTED_VERSIONS => {
                    if let Some(v) = dr.u16() {
                        sh.selected_version = ProtocolVersion(v);
                    }
                }
                ext::KEY_SHARE => sh.key_share_group = dr.u16().map(NamedGroup),
                ext::ALPN => {
                    let proto = dr.vec16().and_then(|l| Reader::new(l).vec8());
                    sh.alpn = proto.map(|p| String::from_utf8_lossy(p).into_owned());
                }
                _ => {}
            }
            sh.extensions.push(RawExtension {
                ext_type: crate::codes::ExtensionType(t),
                data: data.to_vec(),
            });
        }
        Some(sh)
    }

    /// Extension types in wire order.
    pub fn extension_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|e| e.ext_type.0).collect()
    }

    /// The JA3S input string: `version,cipher,ext1-ext2-…` (decimal).
    pub fn ja3s_string(&self) -> String {
        let exts: Vec<String> = self
            .extension_types()
            .iter()
            .map(|t| t.to_string())
            .collect();
        format!(
            "{},{},{}",
            self.legacy_version.0,
            self.cipher_suite.0,
            exts.join("-")
        )
    }

    /// JA3S: MD5 of [`Self::ja3s_string`].
    pub fn ja3s(&self) -> String {
        hex::encode(Md5::digest(self.ja3s_string().as_bytes()))
    }

    /// JA4S (TCP): `t<ver><n-ext><alpn>_<cipher>_<sha256(ext list)[..12]>`.
    pub fn ja4s(&self) -> String {
        let v = match self.selected_version.0 {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            _ => "00",
        };
        let n = self.extensions.len().min(99);
        let alpn = match &self.alpn {
            None => "00".to_owned(),
            Some(a) => {
                let b = a.as_bytes();
                match (b.first(), b.last()) {
                    (Some(f), Some(l))
                        if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() =>
                    {
                        format!("{}{}", *f as char, *l as char)
                    }
                    (Some(f), Some(l)) => {
                        let fh = format!("{f:02x}");
                        let lh = format!("{l:02x}");
                        format!(
                            "{}{}",
                            fh.chars().next().unwrap_or('0'),
                            lh.chars().last().unwrap_or('0')
                        )
                    }
                    _ => "00".to_owned(),
                }
            }
        };
        let list: Vec<String> = self
            .extension_types()
            .iter()
            .map(|t| format!("{t:04x}"))
            .collect();
        let hash = if list.is_empty() {
            "000000000000".to_owned()
        } else {
            let h = hex::encode(Sha256::digest(list.join(",").as_bytes()));
            h.get(..12).unwrap_or("").to_owned()
        };
        format!("t{v}{n:02}{alpn}_{:04x}_{hash}", self.cipher_suite.0)
    }
}

/// Describes the bytes a server sent on one connection (from the first byte).
pub fn describe_server_bytes(bytes: &[u8]) -> FlightDescription {
    let mut d = FlightDescription::default();
    let mut r = Reader::new(bytes);
    let mut encrypted = false;
    let mut hs_buf: Vec<u8> = Vec::new();
    while !r.is_empty() {
        let (Some(ctype), Some(version), Some(body)) = (r.u8(), r.u16(), r.vec16()) else {
            d.problems.push("truncated record".to_owned());
            break;
        };
        d.records.push(RecordSummary {
            content_type: ctype,
            version: ProtocolVersion(version),
            length: body.len(),
            encrypted: encrypted && ctype != content::CHANGE_CIPHER_SPEC,
        });
        if encrypted {
            continue;
        }
        match ctype {
            content::CHANGE_CIPHER_SPEC => {
                let tls13 = d
                    .server_hello
                    .as_ref()
                    .is_some_and(|s| s.selected_version.0 == 0x0304);
                if !tls13 {
                    encrypted = true;
                }
            }
            content::ALERT => {
                if let [l, desc] = body {
                    d.alerts.push(AlertSummary {
                        level: *l,
                        description: AlertDescription(*desc),
                    });
                }
            }
            content::HANDSHAKE => {
                hs_buf.extend_from_slice(body);
                while let Some((typ, msg_body, total)) = next_message(&hs_buf) {
                    d.handshake_types.push(typ);
                    match typ {
                        hs::SERVER_HELLO => match ServerHelloSummary::parse(msg_body) {
                            Some(sh) => {
                                if sh.selected_version.0 == 0x0304 && !sh.hello_retry_request {
                                    encrypted = true;
                                }
                                d.server_hello = Some(sh);
                            }
                            None => d.problems.push("malformed ServerHello".to_owned()),
                        },
                        hs::CERTIFICATE => {
                            let mut cr = Reader::new(msg_body);
                            if let Some(list) = cr.vec24() {
                                let mut lr = Reader::new(list);
                                while let Some(c) = lr.vec24() {
                                    d.certificates.push(c.to_vec());
                                }
                            }
                        }
                        _ => {}
                    }
                    hs_buf.drain(..total.min(hs_buf.len()));
                    if encrypted {
                        break;
                    }
                }
            }
            content::APPLICATION_DATA => encrypted = true,
            _ => {}
        }
    }
    if !hs_buf.is_empty() && !encrypted {
        d.problems.push("incomplete handshake message".to_owned());
    }
    d
}

fn next_message(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
    let mut r = Reader::new(buf);
    let typ = r.u8()?;
    let body = r.vec24()?;
    Some((typ, body, body.len().checked_add(4)?))
}

/// Parses a list of `u16` (helper for callers decoding extension bodies).
pub fn parse_u16_list(bytes: &[u8]) -> Option<Vec<u16>> {
    u16_list(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ja3s_and_ja4s_shapes() {
        let sh = ServerHelloSummary {
            legacy_version: ProtocolVersion(0x0303),
            selected_version: ProtocolVersion(0x0304),
            random: vec![0; 32],
            session_id: vec![],
            cipher_suite: CipherSuite(0x1301),
            compression: 0,
            has_extension_block: true,
            extensions: vec![
                RawExtension {
                    ext_type: crate::codes::ExtensionType(43),
                    data: vec![3, 4],
                },
                RawExtension {
                    ext_type: crate::codes::ExtensionType(51),
                    data: vec![],
                },
            ],
            alpn: None,
            key_share_group: None,
            hello_retry_request: false,
            downgrade_sentinel: None,
        };
        assert_eq!(sh.ja3s_string(), "771,4865,43-51");
        let ja4s = sh.ja4s();
        assert!(ja4s.starts_with("t130200_1301_"), "{ja4s}");
        assert_eq!(ja4s.len(), "t130200_1301_".len() + 12);
    }

    #[test]
    fn garbage_is_described_without_panic() {
        let d = describe_server_bytes(&[22, 3, 3, 0, 9, 2, 0, 0, 5, 1, 2]);
        assert!(!d.problems.is_empty());
    }
}
