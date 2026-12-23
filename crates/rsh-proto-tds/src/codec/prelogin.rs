//! The `PRELOGIN` option table.
//!
//! A table of five-byte entries (token, big-endian offset, big-endian length) ends with
//! `0xFF`; offsets point into the same payload. Options are kept in wire order with their raw
//! values, including tokens this codec does not know.

use serde::{Deserialize, Serialize};

use super::{CodecError, Cursor};

/// Option tokens.
pub mod option {
    /// Client or server version.
    pub const VERSION: u8 = 0x00;
    /// Encryption negotiation.
    pub const ENCRYPTION: u8 = 0x01;
    /// Instance name (null-terminated).
    pub const INSTOPT: u8 = 0x02;
    /// Client thread identifier.
    pub const THREADID: u8 = 0x03;
    /// Multiple active result sets.
    pub const MARS: u8 = 0x04;
    /// Connection and activity identifiers.
    pub const TRACEID: u8 = 0x05;
    /// Federated authentication required.
    pub const FEDAUTHREQUIRED: u8 = 0x06;
    /// Nonce for federated authentication.
    pub const NONCEOPT: u8 = 0x07;
    /// End of the option table.
    pub const TERMINATOR: u8 = 0xFF;
}

/// Values of the encryption option.
pub mod encrypt {
    /// Encryption available but off (login packet only).
    pub const OFF: u8 = 0x00;
    /// Encryption available and on.
    pub const ON: u8 = 0x01;
    /// Encryption not available.
    pub const NOT_SUP: u8 = 0x02;
    /// Encryption required.
    pub const REQ: u8 = 0x03;
    /// Client certificate authentication flag (ORed with the above).
    pub const CLIENT_CERT: u8 = 0x80;
}

/// One option as it appeared on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginOption {
    /// Option token.
    pub token: u8,
    /// Offset of the value in the payload.
    pub offset: u16,
    /// Length of the value.
    pub length: u16,
    /// Raw value.
    #[serde(with = "super::hex_bytes")]
    pub value: Vec<u8>,
}

/// A parsed `PRELOGIN` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prelogin {
    /// Options in wire order.
    pub options: Vec<PreloginOption>,
    /// Length of the option table including the terminator.
    pub table_len: usize,
    /// Irregularities that did not prevent parsing (duplicates, overlaps, unused bytes).
    pub issues: Vec<String>,
}

/// Version option decoded the way clients encode it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginVersion {
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
    /// Build number (big-endian).
    pub build: u16,
    /// Sub-build number (big-endian).
    pub sub_build: u16,
}

/// Whether the option table ends: a terminator byte where an entry would start.
pub fn is_terminated(payload: &[u8]) -> bool {
    payload
        .iter()
        .step_by(5)
        .any(|&token| token == option::TERMINATOR)
}

/// Parses a `PRELOGIN` payload with at most `max_options` table entries.
pub fn parse(payload: &[u8], max_options: usize) -> Result<Prelogin, CodecError> {
    let mut c = Cursor::new(payload);
    let mut options: Vec<PreloginOption> = Vec::new();
    let mut issues = Vec::new();
    loop {
        let at = c.pos();
        let token = c.u8()?;
        if token == option::TERMINATOR {
            break;
        }
        if options.len() >= max_options {
            return Err(CodecError::Limit(format!(
                "more than {max_options} pre-login options"
            )));
        }
        let offset = c.u16_be()?;
        let length = c.u16_be()?;
        let start = usize::from(offset);
        let end = start + usize::from(length);
        let value = payload.get(start..end).ok_or_else(|| {
            CodecError::invalid(
                at,
                format!("option {token:#04x} value {start}..{end} outside payload"),
            )
        })?;
        if options.iter().any(|o| o.token == token) {
            issues.push(format!("duplicate option {token:#04x}"));
        }
        options.push(PreloginOption {
            token,
            offset,
            length,
            value: value.to_vec(),
        });
    }
    let table_len = c.pos();
    for o in &options {
        if o.length > 0 && usize::from(o.offset) < table_len {
            issues.push(format!("option {:#04x} value overlaps the table", o.token));
        }
    }
    let used_end = options
        .iter()
        .map(|o| usize::from(o.offset) + usize::from(o.length))
        .max()
        .unwrap_or(table_len)
        .max(table_len);
    if used_end < payload.len() {
        issues.push(format!(
            "{} trailing bytes after the last value",
            payload.len() - used_end
        ));
    }
    Ok(Prelogin {
        options,
        table_len,
        issues,
    })
}

/// Encodes options in the given order: the table, then the values in the same order.
pub fn encode(options: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, CodecError> {
    let table_len = options.len() * 5 + 1;
    let mut table = Vec::with_capacity(table_len);
    let mut data = Vec::new();
    for (token, value) in options {
        if *token == option::TERMINATOR {
            return Err(CodecError::invalid(
                0,
                "0xFF is the terminator, not an option",
            ));
        }
        let offset = u16::try_from(table_len + data.len())
            .map_err(|_| CodecError::Limit("pre-login payload over 64 KiB".into()))?;
        let length = u16::try_from(value.len())
            .map_err(|_| CodecError::Limit("pre-login value over 64 KiB".into()))?;
        table.push(*token);
        table.extend_from_slice(&offset.to_be_bytes());
        table.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(value);
    }
    table.push(option::TERMINATOR);
    table.extend_from_slice(&data);
    Ok(table)
}

impl Prelogin {
    /// Raw value of the first option with `token`.
    pub fn get(&self, token: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.token == token)
            .map(|o| o.value.as_slice())
    }

    /// The option was present.
    pub fn has(&self, token: u8) -> bool {
        self.options.iter().any(|o| o.token == token)
    }

    /// Requested encryption byte.
    pub fn encryption(&self) -> Option<u8> {
        self.get(option::ENCRYPTION)?.first().copied()
    }

    /// Client version.
    pub fn version(&self) -> Option<PreloginVersion> {
        let v = self.get(option::VERSION)?;
        let b = v.get(..6)?;
        Some(PreloginVersion {
            major: b[0],
            minor: b[1],
            build: u16::from_be_bytes([b[2], b[3]]),
            sub_build: u16::from_be_bytes([b[4], b[5]]),
        })
    }

    /// Instance name, up to its terminator.
    pub fn instance(&self) -> Option<String> {
        let v = self.get(option::INSTOPT)?;
        let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
        Some(String::from_utf8_lossy(&v[..end]).into_owned())
    }

    /// Client thread identifier (big-endian, as clients send it).
    pub fn thread_id(&self) -> Option<u32> {
        let v = self.get(option::THREADID)?;
        let b: [u8; 4] = v.get(..4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    /// MARS byte.
    pub fn mars(&self) -> Option<u8> {
        self.get(option::MARS)?.first().copied()
    }

    /// Federated-authentication-required byte.
    pub fn fed_auth_required(&self) -> Option<u8> {
        self.get(option::FEDAUTHREQUIRED)?.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer_request() {
        // VERSION, ENCRYPTION, INSTOPT (empty name), THREADID, MARS.
        let options = vec![
            (option::VERSION, vec![0x0E, 0x01, 0x02, 0x03, 0x00, 0x00]),
            (option::ENCRYPTION, vec![encrypt::OFF]),
            (option::INSTOPT, vec![0x00]),
            (option::THREADID, vec![0x00, 0x00, 0x12, 0x34]),
            (option::MARS, vec![0x00]),
        ];
        let bytes = encode(&options).expect("encodes");
        assert_eq!(
            &bytes[..26],
            &[
                0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01, 0x02, 0x00, 0x21, 0x00,
                0x01, 0x03, 0x00, 0x22, 0x00, 0x04, 0x04, 0x00, 0x26, 0x00, 0x01, 0xFF
            ]
        );
        let p = parse(&bytes, 16).expect("parses");
        assert_eq!(p.options.len(), 5);
        assert_eq!(p.encryption(), Some(0));
        assert_eq!(p.instance().as_deref(), Some(""));
        assert_eq!(p.thread_id(), Some(0x1234));
        assert_eq!(
            p.version(),
            Some(PreloginVersion {
                major: 14,
                minor: 1,
                build: 0x0203,
                sub_build: 0
            })
        );
        assert!(p.issues.is_empty());
        let again: Vec<(u8, Vec<u8>)> = p
            .options
            .iter()
            .map(|o| (o.token, o.value.clone()))
            .collect();
        assert_eq!(encode(&again).expect("encodes"), bytes);
    }

    #[test]
    fn malformed_tables() {
        assert!(parse(&[], 8).is_err());
        assert!(parse(&[0x00, 0x00], 8).is_err());
        assert!(parse(&[0x00, 0x00, 0x06, 0x00, 0x09, 0xFF], 8).is_err());
        assert!(
            parse(
                &[
                    0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x00, 0xFF
                ],
                1
            )
            .is_err()
        );
        let p = parse(&[0x09, 0x00, 0x00, 0x00, 0x02, 0xFF, 0xAA], 8).expect("tolerated");
        assert_eq!(p.options[0].value, vec![0x09, 0x00]);
        assert_eq!(p.issues.len(), 2);
        assert!(encode(&[(0xFF, vec![])]).is_err());
    }
}
