//! ClientHello parsing. Every field is kept in wire order; nothing is normalised away.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::codec::{Reader, u16_list};
use crate::codes::{CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme, ext};
use crate::hexser;

/// One extension as sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawExtension {
    /// Extension type.
    #[serde(rename = "type")]
    pub ext_type: ExtensionType,
    /// Extension body, raw.
    #[serde(with = "hexser::bytes")]
    pub data: Vec<u8>,
}

/// One TLS 1.3 key share offered by the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyShareEntry {
    /// Group of the share.
    pub group: NamedGroup,
    /// Public key bytes, raw.
    #[serde(with = "hexser::bytes")]
    pub key_exchange: Vec<u8>,
}

/// Something unusual in a ClientHello that did not prevent parsing. Useful for client
/// fingerprinting and tool attribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelloAnomaly {
    /// The `server_name` host name is not valid UTF-8 or not a plausible host name.
    InvalidServerName,
    /// `pre_shared_key` is not the last extension (RFC 8446 §4.2.11).
    PreSharedKeyNotLast,
    /// The client sent a non-empty `renegotiation_info` in an initial handshake.
    NonEmptyRenegotiationInfo,
    /// Bytes after the extensions block.
    TrailingBytes {
        /// Number of trailing bytes.
        count: usize,
    },
    /// An ALPN protocol name that is not valid UTF-8 (kept lossily in `alpn`).
    NonUtf8Alpn,
    /// The hello came in the SSL 2.0-compatible framing (RFC 5246 Appendix E.2). Cipher specs
    /// that only SSL 2.0 defines are not in `cipher_suites`.
    Sslv2Framing,
    /// The record carrying the hello declared an unusual version.
    UnusualRecordVersion {
        /// The declared record version.
        version: ProtocolVersion,
    },
}

/// Entries of one list a client chooses the length of that are copied into the parsed fields
/// ([`ClientHelloInfo::alpn`], [`ClientHelloInfo::key_shares`]). A copy costs many times what
/// an entry takes on the wire; real clients send a handful.
pub const MAX_LISTED_ENTRIES: usize = 64;

/// A parsed ClientHello: what the client sent, in the order it sent it. `extensions` has every
/// extension whole; of the lists read out of their bodies, `alpn` and `key_shares` stop after
/// [`MAX_LISTED_ENTRIES`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHelloInfo {
    /// Version in the header of the first record.
    pub record_version: ProtocolVersion,
    /// `ClientHello.legacy_version`.
    pub legacy_version: ProtocolVersion,
    /// `ClientHello.random`.
    #[serde(with = "hexser::bytes")]
    pub random: Vec<u8>,
    /// `ClientHello.legacy_session_id`.
    #[serde(with = "hexser::bytes")]
    pub session_id: Vec<u8>,
    /// Cipher suites in wire order (GREASE and SCSVs included).
    pub cipher_suites: Vec<CipherSuite>,
    /// Compression methods in wire order.
    #[serde(with = "hexser::bytes")]
    pub compression_methods: Vec<u8>,
    /// All extensions, in wire order, raw.
    pub extensions: Vec<RawExtension>,
    /// `supported_versions` in wire order.
    pub supported_versions: Vec<ProtocolVersion>,
    /// `supported_groups` in wire order.
    pub supported_groups: Vec<NamedGroup>,
    /// `ec_point_formats` in wire order.
    #[serde(with = "hexser::bytes")]
    pub ec_point_formats: Vec<u8>,
    /// `signature_algorithms` in wire order.
    pub signature_algorithms: Vec<SignatureScheme>,
    /// `signature_algorithms_cert` in wire order.
    pub signature_algorithms_cert: Vec<SignatureScheme>,
    /// First `host_name` of `server_name`, when it is valid UTF-8.
    pub sni: Option<String>,
    /// ALPN protocol names (lossy UTF-8; raw bytes are in `extensions`), the first
    /// [`MAX_LISTED_ENTRIES`] of them.
    pub alpn: Vec<String>,
    /// TLS 1.3 key shares in wire order, the first [`MAX_LISTED_ENTRIES`] of them.
    pub key_shares: Vec<KeyShareEntry>,
    /// `psk_key_exchange_modes` in wire order.
    #[serde(with = "hexser::bytes")]
    pub psk_key_exchange_modes: Vec<u8>,
    /// `max_fragment_length` code (1–4), if sent.
    pub max_fragment_length: Option<u8>,
    /// Oddities that did not prevent parsing.
    pub anomalies: Vec<HelloAnomaly>,
    /// The hello had an extensions block, possibly an empty one.
    #[serde(skip)]
    pub(crate) has_extension_block: bool,
    /// What a strict server may refuse although it parses.
    #[serde(skip)]
    pub(crate) oddities: Oddities,
}

/// A hello that did not parse.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub reason: HelloError,
    /// The message had been taken apart: its framing held, and the fault is in what one of its
    /// parts says. A server that has not come that far does not know the hello's version.
    pub taken_apart: bool,
}

impl Refused {
    fn unread(reason: HelloError) -> Self {
        Self {
            reason,
            taken_apart: false,
        }
    }

    fn read(reason: HelloError) -> Self {
        Self {
            reason,
            taken_apart: true,
        }
    }
}

/// Well-formed oddities of a ClientHello that some servers refuse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Oddities {
    /// `supported_groups` or `signature_algorithms` with an empty list.
    pub empty_list: bool,
    /// A `server_name` list with an entry that is no host name, or with two entries.
    pub sni_list: bool,
    /// A host name with a NUL byte or longer than 255 bytes.
    pub sni_value: bool,
    /// A host name entry of no bytes.
    pub sni_empty: bool,
    /// The first host name is not all printable ASCII (a space is not), and has no NUL.
    pub sni_unprintable: bool,
    /// A `server_name` extension with no body.
    pub sni_no_body: bool,
    /// A `status_request` body that does not parse as RFC 6066 §8 defines it.
    pub bad_status_request: bool,
}

/// Why a ClientHello was rejected as malformed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HelloError {
    /// The message ended early.
    #[error("ClientHello truncated or with inconsistent lengths")]
    Truncated,
    /// A list that must not be empty was empty.
    #[error("empty cipher suite or compression list")]
    EmptyList,
    /// The same extension type appeared twice.
    #[error("duplicate extension {ext_type}")]
    DuplicateExtension {
        /// The repeated type.
        ext_type: ExtensionType,
    },
    /// An extension body did not parse.
    #[error("malformed extension {ext_type}")]
    MalformedExtension {
        /// The extension's type.
        ext_type: ExtensionType,
    },
}

impl ClientHelloInfo {
    /// Whether the client sent extension `t`.
    pub fn has_extension(&self, t: u16) -> bool {
        self.extensions.iter().any(|e| e.ext_type.0 == t)
    }

    /// Raw body of extension `t`.
    pub fn extension(&self, t: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|e| e.ext_type.0 == t)
            .map(|e| e.data.as_slice())
    }

    /// Every ALPN protocol name as sent, read from the extension: what is negotiated from a
    /// list of any length costs no memory beyond the bytes of the hello.
    pub(crate) fn alpn_names(&self) -> impl Iterator<Item = &[u8]> + '_ {
        let mut extension = Reader::new(self.extension(ext::ALPN).unwrap_or(&[]));
        let mut names = Reader::new(extension.vec16().unwrap_or(&[]));
        std::iter::from_fn(move || names.vec8())
    }

    /// Every key share as sent, group and public key, read from the extension.
    pub(crate) fn offered_shares(&self) -> impl Iterator<Item = (u16, &[u8])> + '_ {
        let mut extension = Reader::new(self.extension(ext::KEY_SHARE).unwrap_or(&[]));
        let mut shares = Reader::new(extension.vec16().unwrap_or(&[]));
        std::iter::from_fn(move || Some((shares.u16()?, shares.vec16()?)))
    }

    pub(crate) fn offers_suite(&self, s: u16) -> bool {
        self.cipher_suites.iter().any(|c| c.0 == s)
    }

    /// True if the hello offers TLS 1.3 through `supported_versions`.
    pub(crate) fn supports_versions_ext(&self) -> bool {
        self.has_extension(ext::SUPPORTED_VERSIONS)
    }

    /// Parses an SSL 2.0-compatible ClientHello (RFC 5246 Appendix E.2): `message` is what
    /// follows the two-byte record header, from the message type through the challenge.
    pub(crate) fn parse_sslv2(message: &[u8]) -> Result<Self, Refused> {
        let short = || Refused::unread(HelloError::Truncated);
        let mut r = Reader::new(message);
        if r.u8().ok_or_else(short)? != 1 {
            return Err(short());
        }
        let version = r.u16().ok_or_else(short)?;
        let specs_len = usize::from(r.u16().ok_or_else(short)?);
        let session_len = usize::from(r.u16().ok_or_else(short)?);
        let challenge_len = usize::from(r.u16().ok_or_else(short)?);
        let specs = r.take(specs_len).ok_or_else(short)?;
        let session_id = r.take(session_len).ok_or_else(short)?;
        let challenge = r.take(challenge_len).ok_or_else(short)?;
        if !r.is_empty() || session_id.len() > 32 {
            return Err(short());
        }
        if specs.len() % 3 != 0 {
            return Err(Refused::read(HelloError::Truncated));
        }
        if specs.is_empty() {
            return Err(Refused::read(HelloError::EmptyList));
        }
        // A TLS suite is a three-byte spec that begins with zero.
        let cipher_suites = specs
            .chunks_exact(3)
            .filter_map(|spec| match spec {
                [0, a, b] => Some(CipherSuite(u16::from_be_bytes([*a, *b]))),
                _ => None,
            })
            .collect();
        // The challenge is the random, right-justified; a longer one is cut, as OpenSSL does.
        let mut random = vec![0u8; 32];
        let used = challenge.len().min(32);
        for (to, from) in random
            .iter_mut()
            .skip(32usize.saturating_sub(used))
            .zip(challenge.iter().take(used))
        {
            *to = *from;
        }
        Ok(ClientHelloInfo {
            record_version: ProtocolVersion(version),
            legacy_version: ProtocolVersion(version),
            random,
            session_id: session_id.to_vec(),
            cipher_suites,
            compression_methods: vec![0],
            extensions: Vec::new(),
            supported_versions: Vec::new(),
            supported_groups: Vec::new(),
            ec_point_formats: Vec::new(),
            signature_algorithms: Vec::new(),
            signature_algorithms_cert: Vec::new(),
            sni: None,
            alpn: Vec::new(),
            key_shares: Vec::new(),
            psk_key_exchange_modes: Vec::new(),
            max_fragment_length: None,
            anomalies: vec![HelloAnomaly::Sslv2Framing],
            has_extension_block: false,
            oddities: Oddities::default(),
        })
    }

    /// Parses a ClientHello body (the handshake message without its four-byte header).
    pub fn parse(body: &[u8], record_version: u16) -> Result<Self, HelloError> {
        Self::parse_with(body, record_version, None).map_err(|refused| refused.reason)
    }

    /// [`Self::parse`], accepting a second occurrence of an extension type that is not among
    /// `recognised`, where that is given.
    pub(crate) fn parse_with(
        body: &[u8],
        record_version: u16,
        recognised: Option<&[ExtensionType]>,
    ) -> Result<Self, Refused> {
        let cut = || Refused::unread(HelloError::Truncated);
        let mut r = Reader::new(body);
        let legacy_version = r.u16().ok_or_else(cut)?;
        let random = r.take(32).ok_or_else(cut)?.to_vec();
        let session_id = r.vec8().ok_or_else(cut)?;
        if session_id.len() > 32 {
            return Err(cut());
        }
        let suites = r.vec16().ok_or_else(cut)?;
        let cipher_suites: Vec<CipherSuite> = u16_list(suites)
            .ok_or_else(|| Refused::read(HelloError::Truncated))?
            .into_iter()
            .map(CipherSuite)
            .collect();
        let compression = r.vec8().ok_or_else(cut)?;
        if cipher_suites.is_empty() || compression.is_empty() {
            return Err(Refused::read(HelloError::EmptyList));
        }
        let mut hello = ClientHelloInfo {
            record_version: ProtocolVersion(record_version),
            legacy_version: ProtocolVersion(legacy_version),
            random,
            session_id: session_id.to_vec(),
            cipher_suites,
            compression_methods: compression.to_vec(),
            extensions: Vec::new(),
            supported_versions: Vec::new(),
            supported_groups: Vec::new(),
            ec_point_formats: Vec::new(),
            signature_algorithms: Vec::new(),
            signature_algorithms_cert: Vec::new(),
            sni: None,
            alpn: Vec::new(),
            key_shares: Vec::new(),
            psk_key_exchange_modes: Vec::new(),
            max_fragment_length: None,
            anomalies: Vec::new(),
            has_extension_block: false,
            oddities: Oddities::default(),
        };
        if !(0x0300..=0x0304).contains(&record_version) {
            hello.anomalies.push(HelloAnomaly::UnusualRecordVersion {
                version: ProtocolVersion(record_version),
            });
        }
        if r.is_empty() {
            return Ok(hello);
        }
        let exts = r.vec16().ok_or_else(cut)?;
        hello.has_extension_block = true;
        if !r.is_empty() {
            hello.anomalies.push(HelloAnomaly::TrailingBytes {
                count: r.remaining(),
            });
        }
        // The whole block is taken apart before any body is read, as OpenSSL does: a type
        // sent twice is found before what is wrong inside either copy.
        let mut er = Reader::new(exts);
        let mut first_copies = Vec::new();
        // The client chooses how many there are: looking through them again for each would
        // cost their square.
        let mut seen = HashSet::new();
        while !er.is_empty() {
            let t = er.u16().ok_or_else(cut)?;
            let data = er.vec16().ok_or_else(cut)?;
            let repeated = !seen.insert(t);
            if repeated && recognised.is_none_or(|known| known.contains(&ExtensionType(t))) {
                return Err(Refused::unread(HelloError::DuplicateExtension {
                    ext_type: ExtensionType(t),
                }));
            }
            hello.extensions.push(RawExtension {
                ext_type: ExtensionType(t),
                data: data.to_vec(),
            });
            if !repeated {
                first_copies.push((t, data));
            }
        }
        for (t, data) in first_copies {
            hello.parse_extension(t, data).map_err(Refused::read)?;
        }
        if let Some(pos) = hello
            .extensions
            .iter()
            .position(|e| e.ext_type.0 == ext::PRE_SHARED_KEY)
            && pos.saturating_add(1) != hello.extensions.len()
        {
            hello.anomalies.push(HelloAnomaly::PreSharedKeyNotLast);
        }
        Ok(hello)
    }

    /// Records an oddity once, however often the hello shows it: the list stays short.
    fn note(&mut self, anomaly: HelloAnomaly) {
        if !self.anomalies.contains(&anomaly) {
            self.anomalies.push(anomaly);
        }
    }

    fn parse_extension(&mut self, t: u16, data: &[u8]) -> Result<(), HelloError> {
        let bad = || HelloError::MalformedExtension {
            ext_type: ExtensionType(t),
        };
        let mut r = Reader::new(data);
        match t {
            ext::SERVER_NAME => {
                if data.is_empty() {
                    // Allowed in a ServerHello; tolerated in a ClientHello as "no name",
                    // unless the persona refuses it.
                    self.oddities.sni_no_body = true;
                    return Ok(());
                }
                let list = r.vec16().ok_or_else(bad)?;
                if !r.is_empty() || list.is_empty() {
                    return Err(bad());
                }
                let mut lr = Reader::new(list);
                let mut entries = 0usize;
                while !lr.is_empty() {
                    let name_type = lr.u8().ok_or_else(bad)?;
                    let name = lr.vec16().ok_or_else(bad)?;
                    entries = entries.saturating_add(1);
                    if name_type != 0 || entries > 1 {
                        self.oddities.sni_list = true;
                    }
                    self.oddities.sni_empty |= name_type == 0 && name.is_empty();
                    if name_type == 0 && (name.len() > 255 || name.contains(&0)) {
                        self.oddities.sni_value = true;
                    }
                    if name_type == 0 && self.sni.is_none() {
                        match std::str::from_utf8(name) {
                            Ok(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()) => {
                                self.sni = Some(s.to_owned());
                            }
                            _ => {
                                self.oddities.sni_unprintable |=
                                    !name.is_empty() && !name.contains(&0);
                                self.note(HelloAnomaly::InvalidServerName);
                            }
                        }
                    }
                }
            }
            ext::SUPPORTED_GROUPS => {
                let list = r.vec16().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.oddities.empty_list |= list.is_empty();
                self.supported_groups = u16_list(list)
                    .ok_or_else(bad)?
                    .into_iter()
                    .map(NamedGroup)
                    .collect();
            }
            ext::EC_POINT_FORMATS => {
                let list = r.vec8().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.ec_point_formats = list.to_vec();
            }
            ext::SIGNATURE_ALGORITHMS | ext::SIGNATURE_ALGORITHMS_CERT => {
                let list = r.vec16().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.oddities.empty_list |= list.is_empty();
                let v: Vec<SignatureScheme> = u16_list(list)
                    .ok_or_else(bad)?
                    .into_iter()
                    .map(SignatureScheme)
                    .collect();
                if t == ext::SIGNATURE_ALGORITHMS {
                    self.signature_algorithms = v;
                } else {
                    self.signature_algorithms_cert = v;
                }
            }
            ext::ALPN => {
                let list = r.vec16().ok_or_else(bad)?;
                if !r.is_empty() || list.is_empty() {
                    return Err(bad());
                }
                let mut lr = Reader::new(list);
                while !lr.is_empty() {
                    let p = lr.vec8().ok_or_else(bad)?;
                    if p.is_empty() {
                        return Err(bad());
                    }
                    if std::str::from_utf8(p).is_err() {
                        self.note(HelloAnomaly::NonUtf8Alpn);
                    }
                    if self.alpn.len() < MAX_LISTED_ENTRIES {
                        self.alpn.push(String::from_utf8_lossy(p).into_owned());
                    }
                }
            }
            ext::SUPPORTED_VERSIONS => {
                let list = r.vec8().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.supported_versions = u16_list(list)
                    .ok_or_else(bad)?
                    .into_iter()
                    .map(ProtocolVersion)
                    .collect();
            }
            ext::KEY_SHARE => {
                let list = r.vec16().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                let mut lr = Reader::new(list);
                while !lr.is_empty() {
                    let group = lr.u16().ok_or_else(bad)?;
                    let key = lr.vec16().ok_or_else(bad)?;
                    if key.is_empty() {
                        return Err(bad());
                    }
                    if self.key_shares.len() < MAX_LISTED_ENTRIES {
                        self.key_shares.push(KeyShareEntry {
                            group: NamedGroup(group),
                            key_exchange: key.to_vec(),
                        });
                    }
                }
            }
            ext::PSK_KEY_EXCHANGE_MODES => {
                let list = r.vec8().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.psk_key_exchange_modes = list.to_vec();
            }
            ext::MAX_FRAGMENT_LENGTH => {
                let v = r.u8().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                self.max_fragment_length = Some(v);
            }
            ext::RENEGOTIATION_INFO => {
                let inner = r.vec8().ok_or_else(bad)?;
                if !r.is_empty() {
                    return Err(bad());
                }
                if !inner.is_empty() {
                    self.note(HelloAnomaly::NonEmptyRenegotiationInfo);
                }
            }
            ext::STATUS_REQUEST => {
                // Only `ocsp` (1) is defined; a request of another type is left alone.
                let well_formed = match r.u8() {
                    Some(1) => r.vec16().is_some() && r.vec16().is_some() && r.is_empty(),
                    Some(_) => true,
                    None => false,
                };
                self.oddities.bad_status_request = !well_formed;
            }
            ext::EXTENDED_MASTER_SECRET if !data.is_empty() => return Err(bad()),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_hello_without_extensions() {
        let mut b = vec![3, 1];
        b.extend_from_slice(&[0u8; 32]);
        b.extend_from_slice(&[0, 0, 2, 0, 0x2f, 1, 0]);
        let h = ClientHelloInfo::parse(&b, 0x0301).expect("parses");
        assert_eq!(h.cipher_suites, vec![CipherSuite(0x2f)]);
        assert!(h.extensions.is_empty());
    }

    #[test]
    fn duplicate_extension_is_rejected() {
        let mut b = vec![3, 3];
        b.extend_from_slice(&[0u8; 32]);
        b.extend_from_slice(&[0, 0, 2, 0, 0x2f, 1, 0]);
        b.extend_from_slice(&[0, 8, 0, 23, 0, 0, 0, 23, 0, 0]);
        assert!(matches!(
            ClientHelloInfo::parse(&b, 0x0301),
            Err(HelloError::DuplicateExtension { .. })
        ));
    }
}
