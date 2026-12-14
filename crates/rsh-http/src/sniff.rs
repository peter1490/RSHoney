//! Recognition of non-HTTP protocols where a request should start.
//!
//! The signatures are protocol facts (record layouts), not product behaviour.

use crate::anomaly::NonHttpKind;
use crate::head::is_tchar;

/// Verdict on the first bytes of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Sniff {
    /// Not enough bytes to decide.
    NeedMore,
    /// Plausibly HTTP (or at least text that the HTTP parser should see).
    Http,
    NonHttp(NonHttpKind),
}

/// Looks at the first bytes of a request.
pub(crate) fn sniff(buf: &[u8]) -> Sniff {
    let Some(&b0) = buf.first() else {
        return Sniff::NeedMore;
    };
    match b0 {
        b'\r' | b'\n' | b' ' | b'\t' => Sniff::Http,
        b'S' => {
            const SSH: &[u8] = b"SSH-";
            let n = buf.len().min(SSH.len());
            if buf.get(..n) == SSH.get(..n) {
                if n == SSH.len() {
                    Sniff::NonHttp(NonHttpKind::Ssh)
                } else {
                    Sniff::NeedMore
                }
            } else {
                Sniff::Http
            }
        }
        _ if is_tchar(b0) => Sniff::Http,
        0x14..=0x17 => match buf.get(1..5) {
            None => {
                if buf.get(1).is_some_and(|&b| b != 0x03) {
                    Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 })
                } else {
                    Sniff::NeedMore
                }
            }
            Some(&[0x03, minor, hi, lo]) if minor <= 0x04 => Sniff::NonHttp(NonHttpKind::Tls {
                content_type: b0,
                record_version: u16::from_be_bytes([0x03, minor]),
                handshake: b0 == 0x16,
                record_len: u16::from_be_bytes([hi, lo]),
            }),
            Some(_) => Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 }),
        },
        0x03 => match buf.get(1) {
            None => Sniff::NeedMore,
            Some(0x00) => Sniff::NonHttp(NonHttpKind::Tpkt),
            Some(_) => Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 }),
        },
        0x00 => match buf.get(4..8) {
            Some(&[0xfd..=0xff, b'S', b'M', b'B']) => Sniff::NonHttp(NonHttpKind::Smb),
            Some(_) => Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 }),
            None => Sniff::NeedMore,
        },
        _ if b0 & 0x80 != 0 => match buf.get(2) {
            None => Sniff::NeedMore,
            Some(0x01) => Sniff::NonHttp(NonHttpKind::SslV2),
            Some(_) => Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 }),
        },
        _ => Sniff::NonHttp(NonHttpKind::Binary { first_byte: b0 }),
    }
}

/// The first byte of the method that cannot be in a method, if the method so far has one.
/// Leading CR and LF (empty lines) are skipped; the method ends at whitespace or a line end.
pub(crate) fn invalid_method_byte(buf: &[u8]) -> Option<(usize, u8)> {
    let start = buf.iter().position(|&b| b != b'\r' && b != b'\n')?;
    let method = buf.get(start..)?;
    for (i, &b) in method.iter().enumerate() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            return None;
        }
        if !is_tchar(b) {
            return Some((start.saturating_add(i), b));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_protocols() {
        assert_eq!(sniff(b""), Sniff::NeedMore);
        assert_eq!(sniff(b"GET / HTTP/1.1"), Sniff::Http);
        assert_eq!(sniff(b"\r\nGET"), Sniff::Http);
        assert_eq!(sniff(b"SS"), Sniff::NeedMore);
        assert_eq!(
            sniff(b"SSH-2.0-client_1.0\r\n"),
            Sniff::NonHttp(NonHttpKind::Ssh)
        );
        assert_eq!(sniff(b"SEARCH / HTTP/1.1"), Sniff::Http);
        assert_eq!(sniff(&[0x16, 0x03]), Sniff::NeedMore);
        assert_eq!(
            sniff(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01]),
            Sniff::NonHttp(NonHttpKind::Tls {
                content_type: 0x16,
                record_version: 0x0301,
                handshake: true,
                record_len: 512
            })
        );
        assert_eq!(
            sniff(&[0x16, 0x05]),
            Sniff::NonHttp(NonHttpKind::Binary { first_byte: 0x16 })
        );
        assert_eq!(
            sniff(&[0x80, 0x2e, 0x01, 0x00, 0x02]),
            Sniff::NonHttp(NonHttpKind::SslV2)
        );
        assert_eq!(
            sniff(&[0x03, 0x00, 0x00, 0x13]),
            Sniff::NonHttp(NonHttpKind::Tpkt)
        );
        assert_eq!(
            sniff(&[0x00, 0x00, 0x00, 0x2f, 0xff, b'S', b'M', b'B', 0x72]),
            Sniff::NonHttp(NonHttpKind::Smb)
        );
        assert_eq!(sniff(&[0x00, 0x00]), Sniff::NeedMore);
        assert_eq!(
            sniff(b"{\"a\":1}"),
            Sniff::NonHttp(NonHttpKind::Binary { first_byte: b'{' })
        );
    }

    #[test]
    fn method_bytes() {
        assert_eq!(invalid_method_byte(b"GET / HTTP/1.1"), None);
        assert_eq!(invalid_method_byte(b"GE"), None);
        assert_eq!(invalid_method_byte(b"G(T / "), Some((1, b'(')));
        assert_eq!(invalid_method_byte(b"\r\nG\x00"), Some((3, 0)));
        assert_eq!(invalid_method_byte(b"\r\n"), None);
    }
}
