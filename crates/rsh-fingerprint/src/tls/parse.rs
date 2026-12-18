//! Tolerant parsers for TLS/DTLS ClientHello and ServerHello messages.

use serde::{Deserialize, Serialize};

use crate::FingerprintError;
use crate::reader::{Reader, u16_list};

/// Extension type numbers used by the fingerprint methods.
pub mod ext {
    /// server_name (SNI).
    pub const SERVER_NAME: u16 = 0x0000;
    /// supported_groups (formerly elliptic_curves).
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    /// ec_point_formats.
    pub const EC_POINT_FORMATS: u16 = 0x000b;
    /// signature_algorithms.
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    /// application_layer_protocol_negotiation.
    pub const ALPN: u16 = 0x0010;
    /// supported_versions.
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
}

/// TLS handshake message types handled here.
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
/// TLS record content type `handshake`.
const CT_HANDSHAKE: u8 = 22;

/// `ServerHello.random` value that marks a TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Whether `v` is a GREASE value (RFC 8701): `0x?a?a` with equal bytes.
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

/// Record layer flavour of the hello.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HelloFlavor {
    /// TLS over TCP, or TLS handshake messages carried in QUIC CRYPTO frames.
    #[default]
    Tls,
    /// DTLS: 12-byte handshake header, cookie field in the ClientHello, 13-byte record header.
    Dtls,
}

/// Bounds for the parsers. Defaults are generous for real hellos (post-quantum key shares
/// included) and small enough to keep hostile input cheap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsLimits {
    /// Largest handshake message accepted, in bytes.
    pub max_handshake_len: usize,
    /// Largest number of records reassembled.
    pub max_records: usize,
    /// Largest number of extensions kept.
    pub max_extensions: usize,
}

impl Default for TlsLimits {
    fn default() -> Self {
        Self {
            max_handshake_len: 256 * 1024,
            max_records: 256,
            max_extensions: 512,
        }
    }
}

/// One extension, in wire order, with its raw body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsExtension {
    /// Extension type number.
    pub ext_type: u16,
    /// Raw extension body.
    pub data: Vec<u8>,
}

/// A parsed ClientHello. Fields after a truncation point are left empty and `truncated` is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// Record or handshake flavour it was parsed as.
    pub flavor: HelloFlavor,
    /// `legacy_version` (`client_version`).
    pub legacy_version: u16,
    /// Client random (32 bytes unless truncated).
    pub random: Vec<u8>,
    /// Legacy session identifier.
    pub session_id: Vec<u8>,
    /// DTLS cookie (always empty for TLS).
    pub cookie: Vec<u8>,
    /// Cipher suites in wire order, GREASE included.
    pub cipher_suites: Vec<u16>,
    /// Compression methods in wire order.
    pub compression_methods: Vec<u8>,
    /// Extensions in wire order, GREASE included.
    pub extensions: Vec<TlsExtension>,
    /// The message ended early; later fields are missing.
    pub truncated: bool,
    /// Structural oddities noticed while parsing.
    pub anomalies: Vec<String>,
    /// The handshake body as received (without the handshake header). For an SSLv2-compatible
    /// hello: the message after the 2-byte record header, from `msg_type` on.
    pub raw_body: Vec<u8>,
    /// Present when the hello was an SSLv2-compatible CLIENT-HELLO (RFC 5246 Appendix E.2).
    /// The other fields then hold its TLS reading: `cipher_suites` the specs whose first
    /// byte is zero, `random` the challenge right-justified in 32 bytes, `compression_methods`
    /// `[0]`, no extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sslv2: Option<Sslv2Hello>,
}

/// The SSLv2-specific fields of an SSLv2-compatible ClientHello.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sslv2Hello {
    /// Every 3-byte cipher spec in wire order (`0x00XXXX` are TLS suites, others SSLv2-only).
    pub cipher_specs: Vec<u32>,
    /// The challenge as sent.
    pub challenge: Vec<u8>,
    /// `msg_length` of the 2-byte record header.
    pub declared_len: u16,
}

/// A parsed ServerHello (or HelloRetryRequest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    /// Record or handshake flavour it was parsed as.
    pub flavor: HelloFlavor,
    /// `legacy_version` (`server_version`).
    pub legacy_version: u16,
    /// Server random.
    pub random: Vec<u8>,
    /// Legacy session identifier echo.
    pub session_id: Vec<u8>,
    /// Selected cipher suite.
    pub cipher_suite: u16,
    /// Selected compression method.
    pub compression_method: u8,
    /// Extensions in wire order.
    pub extensions: Vec<TlsExtension>,
    /// The message ended early; later fields are missing.
    pub truncated: bool,
    /// Structural oddities noticed while parsing.
    pub anomalies: Vec<String>,
    /// The handshake body as received (without the handshake header).
    pub raw_body: Vec<u8>,
}

/// One handshake message recovered from a record stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeMessage {
    /// Handshake type.
    pub msg_type: u8,
    /// Declared body length.
    pub declared_len: usize,
    /// Body bytes available (shorter than `declared_len` when truncated).
    pub body: Vec<u8>,
}

fn find_ext(exts: &[TlsExtension], t: u16) -> Option<&TlsExtension> {
    exts.iter().find(|e| e.ext_type == t)
}

fn parse_extensions(
    r: &mut Reader<'_>,
    limits: &TlsLimits,
    anomalies: &mut Vec<String>,
) -> (Vec<TlsExtension>, bool) {
    let mut out = Vec::new();
    if r.is_empty() {
        return (out, false);
    }
    let Some(total) = r.u16() else {
        anomalies.push("extensions length truncated".into());
        return (out, true);
    };
    let block = r.take_up_to(usize::from(total));
    let mut truncated = false;
    if block.len() < usize::from(total) {
        anomalies.push("extensions block shorter than declared".into());
        truncated = true;
    }
    let mut er = Reader::new(block);
    while !er.is_empty() {
        if out.len() >= limits.max_extensions {
            anomalies.push("extension count limit reached".into());
            break;
        }
        let Some(ext_type) = er.u16() else {
            truncated = true;
            break;
        };
        let Some(len) = er.u16() else {
            truncated = true;
            // Keep the type: it was on the wire and fingerprints count it.
            out.push(TlsExtension {
                ext_type,
                data: Vec::new(),
            });
            break;
        };
        let data = er.take_up_to(usize::from(len));
        if data.len() < usize::from(len) {
            truncated = true;
        }
        out.push(TlsExtension {
            ext_type,
            data: data.to_vec(),
        });
    }
    if !r.is_empty() {
        anomalies.push(format!("{} trailing bytes after extensions", r.remaining()));
    }
    (out, truncated)
}

/// Strips the handshake header, checking the type. Returns the available body.
fn handshake_body<'a>(
    bytes: &'a [u8],
    want: u8,
    flavor: HelloFlavor,
    limits: &TlsLimits,
    anomalies: &mut Vec<String>,
) -> Result<(&'a [u8], bool), FingerprintError> {
    let mut r = Reader::new(bytes);
    let msg_type = r
        .u8()
        .ok_or(FingerprintError::Truncated("handshake type"))?;
    if msg_type != want {
        return Err(FingerprintError::Malformed(format!(
            "handshake type {msg_type}, expected {want}"
        )));
    }
    let len = r
        .u24()
        .ok_or(FingerprintError::Truncated("handshake length"))?;
    let len = usize::try_from(len).map_err(|_| FingerprintError::LimitExceeded("handshake"))?;
    if len > limits.max_handshake_len {
        return Err(FingerprintError::LimitExceeded("handshake length"));
    }
    if flavor == HelloFlavor::Dtls {
        // message_seq (2), fragment_offset (3), fragment_length (3).
        let _seq = r.u16().ok_or(FingerprintError::Truncated("DTLS header"))?;
        let off = r.u24().ok_or(FingerprintError::Truncated("DTLS header"))?;
        let frag = r.u24().ok_or(FingerprintError::Truncated("DTLS header"))?;
        if off != 0 || usize::try_from(frag).ok() != Some(len) {
            anomalies.push("fragmented DTLS handshake; only the first fragment is parsed".into());
        }
    }
    let body = r.take_up_to(len);
    let truncated = body.len() < len;
    if !r.is_empty() {
        anomalies.push(format!(
            "{} bytes after the handshake message",
            r.remaining()
        ));
    }
    Ok((body, truncated))
}

/// Reassembles handshake messages from a TLS record stream (`0x16` records). Stops at the
/// first non-handshake record, at the record limit, or at the end of input.
pub fn handshake_messages(
    stream: &[u8],
    limits: &TlsLimits,
) -> Result<Vec<HandshakeMessage>, FingerprintError> {
    let mut payload = Vec::new();
    let mut r = Reader::new(stream);
    let mut records = 0usize;
    while !r.is_empty() && records < limits.max_records {
        let Some(ct) = r.u8() else { break };
        if ct != CT_HANDSHAKE {
            if records == 0 {
                return Err(FingerprintError::Malformed(format!(
                    "record content type {ct}, expected handshake"
                )));
            }
            break;
        }
        let Some(_version) = r.u16() else { break };
        let Some(len) = r.u16() else { break };
        let frag = r.take_up_to(usize::from(len));
        if payload.len().saturating_add(frag.len()) > limits.max_handshake_len {
            return Err(FingerprintError::LimitExceeded("handshake reassembly"));
        }
        payload.extend_from_slice(frag);
        records += 1;
    }
    if records == 0 {
        return Err(FingerprintError::Truncated("record header"));
    }
    let mut out = Vec::new();
    let mut hr = Reader::new(&payload);
    while !hr.is_empty() {
        let Some(msg_type) = hr.u8() else { break };
        let Some(len) = hr.u24() else { break };
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let body = hr.take_up_to(len);
        out.push(HandshakeMessage {
            msg_type,
            declared_len: len,
            body: body.to_vec(),
        });
    }
    Ok(out)
}

/// Re-frames a handshake message (header + body) for the hello parsers.
fn reframe(msg: &HandshakeMessage) -> Vec<u8> {
    let len = u32::try_from(msg.declared_len)
        .unwrap_or(u32::MAX)
        .min(0x00ff_ffff);
    let mut v = Vec::with_capacity(msg.body.len().saturating_add(4));
    v.push(msg.msg_type);
    v.extend_from_slice(&len.to_be_bytes()[1..]);
    v.extend_from_slice(&msg.body);
    v
}

/// Strips DTLS record headers (13 bytes) and returns the first record's payload.
fn dtls_first_record(stream: &[u8]) -> Result<&[u8], FingerprintError> {
    let mut r = Reader::new(stream);
    let ct = r.u8().ok_or(FingerprintError::Truncated("record header"))?;
    if ct != CT_HANDSHAKE {
        return Err(FingerprintError::Malformed(format!(
            "record content type {ct}, expected handshake"
        )));
    }
    // version (2), epoch (2), sequence (6), length (2).
    r.take(10)
        .ok_or(FingerprintError::Truncated("DTLS record header"))?;
    let len = r
        .u16()
        .ok_or(FingerprintError::Truncated("record length"))?;
    Ok(r.take_up_to(usize::from(len)))
}

fn looks_like_sslv2_hello(bytes: &[u8]) -> bool {
    // SSLv2 record: 2-byte header with the high bit set, then msg type 1 (CLIENT-HELLO).
    matches!(bytes, [h, _, 1, ..] if h & 0x80 != 0)
}

/// Parses an SSLv2-compatible CLIENT-HELLO (2-byte record header, RFC 5246 Appendix E.2):
/// `msg_type(1) version(2) cipher_spec_length(2) session_id_length(2) challenge_length(2)
/// cipher_specs session_id challenge`.
fn parse_sslv2(bytes: &[u8], limits: &TlsLimits) -> Result<ClientHello, FingerprintError> {
    let mut r = Reader::new(bytes);
    let hdr = r
        .u16()
        .ok_or(FingerprintError::Truncated("SSLv2 record header"))?;
    let declared = hdr & 0x7fff;
    let len = usize::from(declared);
    if len > limits.max_handshake_len {
        return Err(FingerprintError::LimitExceeded("SSLv2 message length"));
    }
    let body = r.take_up_to(len);
    let mut anomalies = Vec::new();
    let mut truncated = body.len() < len;
    if !r.is_empty() {
        anomalies.push(format!("{} bytes after the SSLv2 message", r.remaining()));
    }
    let mut b = Reader::new(body);
    let _msg_type = b
        .u8()
        .ok_or(FingerprintError::Truncated("SSLv2 msg_type"))?;
    let legacy_version = b
        .u16()
        .ok_or(FingerprintError::Truncated("SSLv2 version"))?;
    let mut ch = ClientHello {
        flavor: HelloFlavor::Tls,
        legacy_version,
        random: Vec::new(),
        session_id: Vec::new(),
        cookie: Vec::new(),
        cipher_suites: Vec::new(),
        compression_methods: vec![0],
        extensions: Vec::new(),
        truncated,
        anomalies: Vec::new(),
        raw_body: body.to_vec(),
        sslv2: None,
    };
    let lens = (b.u16(), b.u16(), b.u16());
    let (Some(spec_len), Some(sid_len), Some(chal_len)) = lens else {
        ch.truncated = true;
        anomalies.push("SSLv2 hello truncated in its lengths".into());
        ch.anomalies = anomalies;
        ch.sslv2 = Some(Sslv2Hello {
            cipher_specs: Vec::new(),
            challenge: Vec::new(),
            declared_len: declared,
        });
        return Ok(ch);
    };
    if spec_len % 3 != 0 {
        anomalies.push("cipher_spec_length not a multiple of 3".into());
    }
    if sid_len != 0 && sid_len != 16 {
        anomalies.push(format!("SSLv2 session_id_length {sid_len}"));
    }
    if !(16..=32).contains(&chal_len) {
        anomalies.push(format!("SSLv2 challenge_length {chal_len}"));
    }
    let specs_raw = b.take_up_to(usize::from(spec_len));
    truncated |= specs_raw.len() < usize::from(spec_len);
    let cipher_specs: Vec<u32> = specs_raw
        .chunks_exact(3)
        .filter_map(|c| match c {
            [x, y, z] => Some(u32::from_be_bytes([0, *x, *y, *z])),
            _ => None,
        })
        .collect();
    ch.cipher_suites = cipher_specs
        .iter()
        .filter_map(|s| u16::try_from(*s).ok())
        .collect();
    let sid = b.take_up_to(usize::from(sid_len));
    truncated |= sid.len() < usize::from(sid_len);
    ch.session_id = sid.to_vec();
    let challenge = b.take_up_to(usize::from(chal_len));
    truncated |= challenge.len() < usize::from(chal_len);
    // E.2: the challenge is the ClientHello random, right-justified with leading zeros.
    let tail = challenge
        .get(challenge.len().saturating_sub(32)..)
        .unwrap_or(&[]);
    let mut random = vec![0u8; 32usize.saturating_sub(tail.len())];
    random.extend_from_slice(tail);
    ch.random = random;
    if !b.is_empty() {
        anomalies.push(format!("{} bytes after the SSLv2 challenge", b.remaining()));
    }
    ch.truncated = truncated;
    ch.anomalies = anomalies;
    ch.sslv2 = Some(Sslv2Hello {
        cipher_specs,
        challenge: challenge.to_vec(),
        declared_len: declared,
    });
    Ok(ch)
}

impl ClientHello {
    /// Parses a ClientHello from any of: a TLS record stream (first byte `0x16`), a bare
    /// handshake message (first byte `0x01`), an SSLv2-compatible CLIENT-HELLO (2-byte
    /// header with the high bit set). Uses default limits and TLS flavour.
    pub fn parse(bytes: &[u8]) -> Result<Self, FingerprintError> {
        Self::parse_with(bytes, HelloFlavor::Tls, &TlsLimits::default())
    }

    /// Parses with an explicit flavour and limits. For DTLS, `bytes` may start with a DTLS
    /// record header or with the 12-byte DTLS handshake header.
    pub fn parse_with(
        bytes: &[u8],
        flavor: HelloFlavor,
        limits: &TlsLimits,
    ) -> Result<Self, FingerprintError> {
        match (flavor, bytes.first()) {
            (_, None) => Err(FingerprintError::Truncated("empty input")),
            (HelloFlavor::Tls, Some(&CT_HANDSHAKE)) => {
                let msgs = handshake_messages(bytes, limits)?;
                let msg = msgs
                    .iter()
                    .find(|m| m.msg_type == HS_CLIENT_HELLO)
                    .ok_or(FingerprintError::NotFound("ClientHello in record stream"))?;
                Self::parse_handshake(&reframe(msg), flavor, limits)
            }
            (HelloFlavor::Dtls, Some(&CT_HANDSHAKE)) => {
                Self::parse_handshake(dtls_first_record(bytes)?, flavor, limits)
            }
            (HelloFlavor::Tls, Some(_)) if looks_like_sslv2_hello(bytes) => {
                parse_sslv2(bytes, limits)
            }
            _ => Self::parse_handshake(bytes, flavor, limits),
        }
    }

    /// Parses a bare handshake message (header included).
    pub fn parse_handshake(
        bytes: &[u8],
        flavor: HelloFlavor,
        limits: &TlsLimits,
    ) -> Result<Self, FingerprintError> {
        let mut anomalies = Vec::new();
        let (body, mut truncated) =
            handshake_body(bytes, HS_CLIENT_HELLO, flavor, limits, &mut anomalies)?;
        let mut r = Reader::new(body);
        let legacy_version = r
            .u16()
            .ok_or(FingerprintError::Truncated("client_version"))?;
        let random = r
            .take(32)
            .ok_or(FingerprintError::Truncated("client random"))?
            .to_vec();
        let mut ch = ClientHello {
            flavor,
            legacy_version,
            random,
            session_id: Vec::new(),
            cookie: Vec::new(),
            cipher_suites: Vec::new(),
            compression_methods: Vec::new(),
            extensions: Vec::new(),
            truncated,
            anomalies: Vec::new(),
            raw_body: body.to_vec(),
            sslv2: None,
        };
        let mut parse_rest = || -> Option<()> {
            ch.session_id = r.vec8()?.to_vec();
            if flavor == HelloFlavor::Dtls {
                ch.cookie = r.vec8()?.to_vec();
            }
            let suites = r.vec16()?;
            if suites.len() % 2 != 0 {
                anomalies.push("odd cipher_suites length".into());
            }
            ch.cipher_suites = u16_list(suites);
            ch.compression_methods = r.vec8()?.to_vec();
            Some(())
        };
        if parse_rest().is_none() {
            truncated = true;
            anomalies.push("ClientHello truncated before extensions".into());
        } else {
            let (exts, ext_trunc) = parse_extensions(&mut r, limits, &mut anomalies);
            ch.extensions = exts;
            truncated |= ext_trunc;
        }
        ch.truncated = truncated;
        ch.anomalies = anomalies;
        Ok(ch)
    }

    /// First extension of type `t`.
    pub fn extension(&self, t: u16) -> Option<&TlsExtension> {
        find_ext(&self.extensions, t)
    }

    /// Extension types in wire order (GREASE included).
    pub fn extension_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|e| e.ext_type).collect()
    }

    /// First `host_name` entry of the SNI extension, lossily decoded.
    pub fn server_name(&self) -> Option<String> {
        let e = self.extension(ext::SERVER_NAME)?;
        let mut r = Reader::new(&e.data);
        let list = r.vec16()?;
        let mut lr = Reader::new(list);
        while !lr.is_empty() {
            let name_type = lr.u8()?;
            let name = lr.vec16()?;
            if name_type == 0 {
                return Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        None
    }

    /// ALPN protocol names in wire order (raw bytes).
    pub fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        self.extension(ext::ALPN)
            .map(|e| alpn_list(&e.data))
            .unwrap_or_default()
    }

    /// supported_groups values in wire order (GREASE included).
    pub fn supported_groups(&self) -> Vec<u16> {
        self.extension(ext::SUPPORTED_GROUPS)
            .and_then(|e| Reader::new(&e.data).vec16().map(u16_list))
            .unwrap_or_default()
    }

    /// ec_point_formats values in wire order.
    pub fn ec_point_formats(&self) -> Vec<u8> {
        self.extension(ext::EC_POINT_FORMATS)
            .and_then(|e| Reader::new(&e.data).vec8().map(<[u8]>::to_vec))
            .unwrap_or_default()
    }

    /// signature_algorithms values in wire order (GREASE included).
    pub fn signature_algorithms(&self) -> Vec<u16> {
        self.extension(ext::SIGNATURE_ALGORITHMS)
            .and_then(|e| Reader::new(&e.data).vec16().map(u16_list))
            .unwrap_or_default()
    }

    /// supported_versions values in wire order (GREASE included).
    pub fn supported_versions(&self) -> Vec<u16> {
        self.extension(ext::SUPPORTED_VERSIONS)
            .and_then(|e| Reader::new(&e.data).vec8().map(u16_list))
            .unwrap_or_default()
    }
}

/// Parses an ALPN `ProtocolNameList`.
pub(crate) fn alpn_list(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut r = Reader::new(data);
    let Some(list) = r.vec16() else {
        return out;
    };
    let mut lr = Reader::new(list);
    while let Some(p) = lr.vec8() {
        out.push(p.to_vec());
    }
    out
}

impl ServerHello {
    /// Parses a ServerHello from a TLS record stream or a bare handshake message.
    pub fn parse(bytes: &[u8]) -> Result<Self, FingerprintError> {
        Self::parse_with(bytes, HelloFlavor::Tls, &TlsLimits::default())
    }

    /// Parses with an explicit flavour and limits.
    pub fn parse_with(
        bytes: &[u8],
        flavor: HelloFlavor,
        limits: &TlsLimits,
    ) -> Result<Self, FingerprintError> {
        match (flavor, bytes.first()) {
            (_, None) => Err(FingerprintError::Truncated("empty input")),
            (HelloFlavor::Tls, Some(&CT_HANDSHAKE)) => {
                let msgs = handshake_messages(bytes, limits)?;
                let msg = msgs
                    .iter()
                    .find(|m| m.msg_type == HS_SERVER_HELLO)
                    .ok_or(FingerprintError::NotFound("ServerHello in record stream"))?;
                Self::parse_handshake(&reframe(msg), flavor, limits)
            }
            (HelloFlavor::Dtls, Some(&CT_HANDSHAKE)) => {
                Self::parse_handshake(dtls_first_record(bytes)?, flavor, limits)
            }
            _ => Self::parse_handshake(bytes, flavor, limits),
        }
    }

    /// Parses a bare handshake message (header included).
    pub fn parse_handshake(
        bytes: &[u8],
        flavor: HelloFlavor,
        limits: &TlsLimits,
    ) -> Result<Self, FingerprintError> {
        let mut anomalies = Vec::new();
        let (body, mut truncated) =
            handshake_body(bytes, HS_SERVER_HELLO, flavor, limits, &mut anomalies)?;
        let mut r = Reader::new(body);
        let legacy_version = r
            .u16()
            .ok_or(FingerprintError::Truncated("server_version"))?;
        let random = r
            .take(32)
            .ok_or(FingerprintError::Truncated("server random"))?
            .to_vec();
        let session_id = r
            .vec8()
            .ok_or(FingerprintError::Truncated("session id"))?
            .to_vec();
        let cipher_suite = r.u16().ok_or(FingerprintError::Truncated("cipher suite"))?;
        let mut sh = ServerHello {
            flavor,
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression_method: 0,
            extensions: Vec::new(),
            truncated,
            anomalies: Vec::new(),
            raw_body: body.to_vec(),
        };
        match r.u8() {
            Some(c) => {
                sh.compression_method = c;
                let (exts, t) = parse_extensions(&mut r, limits, &mut anomalies);
                sh.extensions = exts;
                truncated |= t;
            }
            None => {
                truncated = true;
                anomalies.push("ServerHello truncated before compression method".into());
            }
        }
        sh.truncated = truncated;
        sh.anomalies = anomalies;
        Ok(sh)
    }

    /// First extension of type `t`.
    pub fn extension(&self, t: u16) -> Option<&TlsExtension> {
        find_ext(&self.extensions, t)
    }

    /// Extension types in wire order.
    pub fn extension_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|e| e.ext_type).collect()
    }

    /// The version from supported_versions if present, else `legacy_version`.
    pub fn selected_version(&self) -> u16 {
        self.extension(ext::SUPPORTED_VERSIONS)
            .and_then(|e| Reader::new(&e.data).u16())
            .unwrap_or(self.legacy_version)
    }

    /// The selected ALPN protocol, if any.
    pub fn alpn(&self) -> Option<Vec<u8>> {
        self.extension(ext::ALPN)
            .and_then(|e| alpn_list(&e.data).into_iter().next())
    }

    /// Whether this is a TLS 1.3 HelloRetryRequest.
    pub fn is_hello_retry_request(&self) -> bool {
        self.random.as_slice() == HRR_RANDOM.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_values() {
        let all: Vec<u16> = (0..=0xffffu16).filter(|v| is_grease(*v)).collect();
        assert_eq!(all.len(), 16);
        assert_eq!(all.first(), Some(&0x0a0a));
        assert_eq!(all.last(), Some(&0xfafa));
        assert!(!is_grease(0x0a1a));
    }
}
