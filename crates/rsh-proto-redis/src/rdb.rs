//! Would-be persistence content: the keyspace a client sees, serialised as an RDB-style dump.
//!
//! Layout (the public RDB format, generic encodings only): `REDIS` and four version digits,
//! auxiliary fields (`0xFA`), then per database `0xFE` select, `0xFB` sizes, and each key with
//! an optional `0xFC` millisecond expiry and a type byte (0 string, 1 list, 2 set, 4 hash),
//! then `0xFF` and an eight-byte little-endian CRC-64 (Jones polynomial) or eight zero bytes.
//! Strings that are canonical decimal integers use the 8/16/32-bit integer encodings; nothing
//! is compressed. The content is produced in chunks and never written to the host.

use bytes::Bytes;

use crate::keyspace::{Data, Entry};

const fn crc_table() -> [u64; 256] {
    // Reflected form of the Jones polynomial 0xad93d23594c935a9.
    const POLY: u64 = 0x95ac_9329_ac4b_c9b5;
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u64; 256] = crc_table();

/// CRC-64 (Jones polynomial, reflected, initial value `crc`).
pub fn crc64(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        let idx = usize::from((crc as u8) ^ b);
        crc = CRC_TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// Header fields of the dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdbHeader {
    /// Four ASCII digits.
    pub version: String,
    /// Auxiliary fields, in order.
    pub aux: Vec<(String, String)>,
    /// Write the CRC-64 trailer (otherwise zeros).
    pub checksum: bool,
}

struct Out<'a> {
    sink: &'a mut dyn FnMut(&[u8]),
    buf: Vec<u8>,
    crc: u64,
}

impl Out<'_> {
    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 16 * 1024 {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.crc = crc64(self.crc, &self.buf);
            (self.sink)(&self.buf);
            self.buf.clear();
        }
    }

    fn len(&mut self, n: u64) {
        if n < 64 {
            self.bytes(&[n as u8]);
        } else if n < 16384 {
            self.bytes(&[0x40 | (n >> 8) as u8, n as u8]);
        } else if let Ok(n32) = u32::try_from(n) {
            self.bytes(&[0x80]);
            self.bytes(&n32.to_be_bytes());
        } else {
            self.bytes(&[0x81]);
            self.bytes(&n.to_be_bytes());
        }
    }

    fn usize_len(&mut self, n: usize) {
        self.len(u64::try_from(n).unwrap_or(u64::MAX));
    }

    fn string(&mut self, s: &[u8]) {
        if let Some(v) = canonical_int(s) {
            if let Ok(x) = i8::try_from(v) {
                self.bytes(&[0xC0]);
                self.bytes(&x.to_le_bytes());
                return;
            }
            if let Ok(x) = i16::try_from(v) {
                self.bytes(&[0xC1]);
                self.bytes(&x.to_le_bytes());
                return;
            }
            if let Ok(x) = i32::try_from(v) {
                self.bytes(&[0xC2]);
                self.bytes(&x.to_le_bytes());
                return;
            }
        }
        self.usize_len(s.len());
        self.bytes(s);
    }
}

/// The integer `s` spells, if it spells it canonically (no sign on zero, no leading zeros).
fn canonical_int(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 11 {
        return None;
    }
    let text = std::str::from_utf8(s).ok()?;
    let v: i64 = text.parse().ok()?;
    (v.to_string() == text).then_some(v)
}

/// Serialises `dbs` into `sink`, chunk by chunk. Returns the number of keys written.
pub fn write(
    header: &RdbHeader,
    dbs: &[(u32, Vec<(Bytes, Entry)>)],
    sink: &mut dyn FnMut(&[u8]),
) -> u64 {
    let mut o = Out {
        sink,
        buf: Vec::with_capacity(16 * 1024),
        crc: 0,
    };
    o.bytes(b"REDIS");
    o.bytes(header.version.as_bytes());
    for (k, v) in &header.aux {
        o.bytes(&[0xFA]);
        o.string(k.as_bytes());
        o.string(v.as_bytes());
    }
    let mut keys = 0u64;
    for (db, entries) in dbs {
        o.bytes(&[0xFE]);
        o.len(u64::from(*db));
        o.bytes(&[0xFB]);
        o.usize_len(entries.len());
        o.usize_len(
            entries
                .iter()
                .filter(|(_, e)| e.expire_at_ms.is_some())
                .count(),
        );
        for (key, e) in entries {
            if let Some(ms) = e.expire_at_ms {
                o.bytes(&[0xFC]);
                o.bytes(&ms.to_le_bytes());
            }
            match &e.data {
                Data::Str(v) => {
                    o.bytes(&[0]);
                    o.string(key);
                    o.string(v);
                }
                Data::List(items) => {
                    o.bytes(&[1]);
                    o.string(key);
                    o.usize_len(items.len());
                    for x in items {
                        o.string(x);
                    }
                }
                Data::Set(items) => {
                    o.bytes(&[2]);
                    o.string(key);
                    o.usize_len(items.len());
                    for x in items {
                        o.string(x);
                    }
                }
                Data::Hash(kv) => {
                    o.bytes(&[4]);
                    o.string(key);
                    o.usize_len(kv.len());
                    for (f, v) in kv {
                        o.string(f);
                        o.string(v);
                    }
                }
            }
            keys = keys.saturating_add(1);
        }
    }
    o.bytes(&[0xFF]);
    o.flush();
    let trailer = if header.checksum {
        o.crc.to_le_bytes()
    } else {
        [0u8; 8]
    };
    (o.sink)(&trailer);
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64_check_value() {
        // Check value of the Jones CRC-64 with initial value 0 over "123456789".
        assert_eq!(crc64(0, b"123456789"), 0xe9c6_d914_c4b8_d9ca);
    }

    #[test]
    fn layout() {
        let h = RdbHeader {
            version: "0009".into(),
            aux: vec![("k".into(), "v".into())],
            checksum: true,
        };
        let dbs = vec![(
            0,
            vec![
                (
                    Bytes::from_static(b"a"),
                    Entry {
                        data: Data::Str(Bytes::from_static(b"12")),
                        expire_at_ms: None,
                    },
                ),
                (
                    Bytes::from_static(b"b"),
                    Entry {
                        data: Data::Str(Bytes::from_static(b"x")),
                        expire_at_ms: Some(1),
                    },
                ),
            ],
        )];
        let mut out = Vec::new();
        let n = write(&h, &dbs, &mut |c| out.extend_from_slice(c));
        assert_eq!(n, 2);
        let body_len = out.len() - 8;
        let expected: &[u8] = &[
            b'R', b'E', b'D', b'I', b'S', b'0', b'0', b'0', b'9', 0xFA, 1, b'k', 1, b'v', 0xFE, 0,
            0xFB, 2, 1, 0, 1, b'a', 0xC0, 12, 0xFC, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, b'b', 1, b'x',
            0xFF,
        ];
        assert_eq!(&out[..body_len], expected);
        assert_eq!(out[body_len..], crc64(0, expected).to_le_bytes());
    }

    #[test]
    fn lengths_and_ints() {
        assert_eq!(canonical_int(b"-5"), Some(-5));
        assert_eq!(canonical_int(b"05"), None);
        assert_eq!(canonical_int(b"+5"), None);
        let mut out = Vec::new();
        let mut sink = |c: &[u8]| out.extend_from_slice(c);
        let mut o = Out {
            sink: &mut sink,
            buf: Vec::new(),
            crc: 0,
        };
        o.len(63);
        o.len(64);
        o.len(16384);
        o.len(1 << 33);
        o.flush();
        drop(o);
        assert_eq!(
            out,
            vec![
                63, 0x40, 64, 0x80, 0, 0, 0x40, 0, 0x81, 0, 0, 0, 2, 0, 0, 0, 0
            ]
        );
    }
}
