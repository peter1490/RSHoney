//! TLS: tolerant hello parsers, JA3/JA3S, JA4, and (feature `ja4plus`) JA4S.

mod ja3;
mod ja4;
#[cfg(feature = "ja4plus")]
mod ja4s;
mod parse;

pub use ja3::{Ja3, ja3, ja3_fingerprint, ja3_from_parts, ja3n, ja3s, ja3s_fingerprint};
pub use ja4::{Ja4, Ja4Transport, ja4, ja4_fingerprint, version_code};
#[cfg(feature = "ja4plus")]
pub use ja4s::{Ja4s, ja4s, ja4s_fingerprint};
pub use parse::{
    ClientHello, HandshakeMessage, HelloFlavor, ServerHello, Sslv2Hello, TlsExtension, TlsLimits,
    ext, handshake_messages, is_grease,
};

/// Builders for synthetic hello messages, used by tests and by the JARM prober.
pub mod build {
    /// Serialises a TLS extension (type, length, body).
    pub fn extension(ext_type: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(body.len().saturating_add(4));
        v.extend_from_slice(&ext_type.to_be_bytes());
        v.extend_from_slice(&len16(body.len()));
        v.extend_from_slice(body);
        v
    }

    /// Big-endian 16-bit length, saturating.
    pub fn len16(n: usize) -> [u8; 2] {
        u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes()
    }

    /// Big-endian 24-bit length, saturating.
    pub fn len24(n: usize) -> [u8; 3] {
        let n = u32::try_from(n).unwrap_or(0x00ff_ffff).min(0x00ff_ffff);
        let b = n.to_be_bytes();
        [b[1], b[2], b[3]]
    }

    /// A TLS ClientHello handshake message (header included).
    pub fn client_hello(
        legacy_version: u16,
        random: &[u8; 32],
        session_id: &[u8],
        cipher_suites: &[u16],
        compression: &[u8],
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(random);
        body.push(u8::try_from(session_id.len()).unwrap_or(u8::MAX));
        body.extend_from_slice(session_id);
        body.extend_from_slice(&len16(cipher_suites.len().saturating_mul(2)));
        for c in cipher_suites {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(u8::try_from(compression.len()).unwrap_or(u8::MAX));
        body.extend_from_slice(compression);
        let ext_len: usize = extensions.iter().map(Vec::len).sum();
        body.extend_from_slice(&len16(ext_len));
        for e in extensions {
            body.extend_from_slice(e);
        }
        handshake(1, &body)
    }

    /// A TLS ServerHello handshake message (header included). `extensions = None` omits the
    /// extensions block entirely.
    pub fn server_hello(
        legacy_version: u16,
        random: &[u8; 32],
        session_id: &[u8],
        cipher_suite: u16,
        extensions: Option<&[Vec<u8>]>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(random);
        body.push(u8::try_from(session_id.len()).unwrap_or(u8::MAX));
        body.extend_from_slice(session_id);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        if let Some(exts) = extensions {
            let ext_len: usize = exts.iter().map(Vec::len).sum();
            body.extend_from_slice(&len16(ext_len));
            for e in exts {
                body.extend_from_slice(e);
            }
        }
        handshake(2, &body)
    }

    /// Wraps a body in a handshake header.
    pub fn handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(body.len().saturating_add(4));
        v.push(msg_type);
        v.extend_from_slice(&len24(body.len()));
        v.extend_from_slice(body);
        v
    }

    /// Wraps a payload in one TLS record of content type `ct`.
    pub fn record(ct: u8, version: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(payload.len().saturating_add(5));
        v.push(ct);
        v.extend_from_slice(&version.to_be_bytes());
        v.extend_from_slice(&len16(payload.len()));
        v.extend_from_slice(payload);
        v
    }

    /// SNI extension for one host name.
    pub fn sni(host: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&len16(host.len().saturating_add(3)));
        body.push(0);
        body.extend_from_slice(&len16(host.len()));
        body.extend_from_slice(host);
        extension(0x0000, &body)
    }

    /// ALPN extension.
    pub fn alpn(protocols: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protocols {
            list.push(u8::try_from(p.len()).unwrap_or(u8::MAX));
            list.extend_from_slice(p);
        }
        let mut body = len16(list.len()).to_vec();
        body.extend_from_slice(&list);
        extension(0x0010, &body)
    }

    /// An extension whose body is a 16-bit-length-prefixed list of `u16` values.
    pub fn u16_list_ext(ext_type: u16, values: &[u16]) -> Vec<u8> {
        let mut body = len16(values.len().saturating_mul(2)).to_vec();
        for v in values {
            body.extend_from_slice(&v.to_be_bytes());
        }
        extension(ext_type, &body)
    }

    /// An extension whose body is an 8-bit-length-prefixed list of `u16` values
    /// (supported_versions in a ClientHello).
    pub fn u16_list8_ext(ext_type: u16, values: &[u16]) -> Vec<u8> {
        let mut body = vec![u8::try_from(values.len().saturating_mul(2)).unwrap_or(u8::MAX)];
        for v in values {
            body.extend_from_slice(&v.to_be_bytes());
        }
        extension(ext_type, &body)
    }
}
