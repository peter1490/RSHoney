//! A minimal ZIP writer for the development archive builder: stored entries (no compression),
//! each encrypted with the traditional PKWARE cipher ("ZipCrypto"), which every `unzip` reads.
//!
//! ZipCrypto is weak cryptography. It is the convention for passing malware between analysts
//! (password `infected`): it stops accidental execution and antivirus interference, it does
//! not keep a determined reader out. The production builder (`rsh_malware::export_archive`)
//! writes WinZip AES-256 (AE-2) by default.

use rsh_base::Env;

/// Why an archive could not be written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ZipError {
    /// An entry or the archive exceeds the 4 GiB limit of ZIP without ZIP64.
    #[error("entry or archive too large for ZIP without ZIP64")]
    TooLarge,
    /// Too many entries.
    #[error("too many entries")]
    TooManyEntries,
    /// The password is empty or not printable ASCII.
    #[error("the password must be 1 to 128 printable ASCII characters")]
    BadPassword,
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC: [u32; 256] = crc_table();

fn crc_update(crc: u32, b: u8) -> u32 {
    CRC[usize::from((crc as u8) ^ b)] ^ (crc >> 8)
}

/// CRC-32 (IEEE) of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(0xFFFF_FFFFu32, |c, b| crc_update(c, *b))
}

/// The traditional PKWARE stream cipher.
#[derive(Clone)]
pub struct ZipCrypto {
    k: [u32; 3],
}

impl ZipCrypto {
    /// Keys initialised from `password`.
    pub fn new(password: &[u8]) -> Self {
        let mut z = Self {
            k: [0x1234_5678, 0x2345_6789, 0x3456_7890],
        };
        for b in password {
            z.update(*b);
        }
        z
    }

    fn update(&mut self, b: u8) {
        self.k[0] = crc_update(self.k[0], b);
        self.k[1] = self.k[1]
            .wrapping_add(self.k[0] & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.k[2] = crc_update(self.k[2], (self.k[1] >> 24) as u8);
    }

    fn stream_byte(&self) -> u8 {
        let t = (self.k[2] | 2) & 0xFFFF;
        (t.wrapping_mul(t ^ 1) >> 8) as u8
    }

    /// Encrypts one byte.
    pub fn encrypt(&mut self, p: u8) -> u8 {
        let c = p ^ self.stream_byte();
        self.update(p);
        c
    }

    /// Decrypts one byte.
    pub fn decrypt(&mut self, c: u8) -> u8 {
        let p = c ^ self.stream_byte();
        self.update(p);
        p
    }
}

fn u16le(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn u32le(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Most entries in one archive.
pub const MAX_ENTRIES: usize = 1024;

/// Writes a ZIP of `entries` (`(name, bytes)`), each stored and ZipCrypto-encrypted with
/// `password`. Names are written as given: callers pass digests, never attacker names.
/// The 11 random bytes of each encryption header come from `env`.
pub fn write_encrypted(
    entries: &[(String, &[u8])],
    password: &str,
    env: &dyn Env,
) -> Result<Vec<u8>, ZipError> {
    if password.is_empty()
        || password.len() > 128
        || !password.bytes().all(|b| (0x20..0x7F).contains(&b))
    {
        return Err(ZipError::BadPassword);
    }
    if entries.len() > MAX_ENTRIES {
        return Err(ZipError::TooManyEntries);
    }
    // 1980-01-01 00:00: no clock value in the archive.
    let (dos_time, dos_date) = (0u16, 0x0021u16);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).map_err(|_| ZipError::TooLarge)?;
        let size = u32::try_from(data.len()).map_err(|_| ZipError::TooLarge)?;
        let csize = size.checked_add(12).ok_or(ZipError::TooLarge)?;
        let name_len = u16::try_from(name.len()).map_err(|_| ZipError::TooLarge)?;
        let crc = crc32(data);
        let mut header = [0u8; 12];
        env.fill_random(&mut header[..11]);
        header[11] = (crc >> 24) as u8;
        let mut cipher = ZipCrypto::new(password.as_bytes());
        // Local file header.
        u32le(&mut out, 0x0403_4b50);
        u16le(&mut out, 20);
        u16le(&mut out, 0x0001);
        u16le(&mut out, 0);
        u16le(&mut out, dos_time);
        u16le(&mut out, dos_date);
        u32le(&mut out, crc);
        u32le(&mut out, csize);
        u32le(&mut out, size);
        u16le(&mut out, name_len);
        u16le(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend(header.iter().map(|b| cipher.encrypt(*b)));
        out.extend(data.iter().map(|b| cipher.encrypt(*b)));
        // Central directory entry (made by Unix, mode 0600 regular file).
        u32le(&mut central, 0x0201_4b50);
        u16le(&mut central, (3 << 8) | 20);
        u16le(&mut central, 20);
        u16le(&mut central, 0x0001);
        u16le(&mut central, 0);
        u16le(&mut central, dos_time);
        u16le(&mut central, dos_date);
        u32le(&mut central, crc);
        u32le(&mut central, csize);
        u32le(&mut central, size);
        u16le(&mut central, name_len);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u16le(&mut central, 0);
        u32le(&mut central, 0o100_600 << 16);
        u32le(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = u32::try_from(out.len()).map_err(|_| ZipError::TooLarge)?;
    let cd_size = u32::try_from(central.len()).map_err(|_| ZipError::TooLarge)?;
    let n = u16::try_from(entries.len()).map_err(|_| ZipError::TooManyEntries)?;
    out.extend_from_slice(&central);
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, n);
    u16le(&mut out, n);
    u32le(&mut out, cd_size);
    u32le(&mut out, cd_offset);
    u16le(&mut out, 0);
    u32::try_from(out.len()).map_err(|_| ZipError::TooLarge)?;
    Ok(out)
}

/// Reads back an archive written by [`write_encrypted`] (tests and self-checks): every entry's
/// name and decrypted bytes, or `None` when the archive is malformed, the password is wrong or
/// a CRC does not match. Bounded by the input.
pub fn read_encrypted(zip: &[u8], password: &str) -> Option<Vec<(String, Vec<u8>)>> {
    let le16 = |at: usize| -> Option<u16> {
        let b = zip.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    let le32 = |at: usize| -> Option<u32> {
        let b = zip.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut at = 0usize;
    let mut out = Vec::new();
    while le32(at)? == 0x0403_4b50 {
        let crc = le32(at + 14)?;
        let csize = usize::try_from(le32(at + 18)?).ok()?;
        let size = usize::try_from(le32(at + 22)?).ok()?;
        let name_len = usize::from(le16(at + 26)?);
        let extra = usize::from(le16(at + 28)?);
        let name_start = at.checked_add(30)?;
        let name = String::from_utf8(
            zip.get(name_start..name_start.checked_add(name_len)?)?
                .to_vec(),
        )
        .ok()?;
        let data_start = name_start.checked_add(name_len)?.checked_add(extra)?;
        let enc = zip.get(data_start..data_start.checked_add(csize)?)?;
        if csize != size.checked_add(12)? {
            return None;
        }
        let mut cipher = ZipCrypto::new(password.as_bytes());
        let plain: Vec<u8> = enc.iter().map(|c| cipher.decrypt(*c)).collect();
        let (head, data) = plain.split_at(12);
        if head[11] != (crc >> 24) as u8 || crc32(data) != crc {
            return None;
        }
        out.push((name, data.to_vec()));
        at = data_start.checked_add(csize)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn round_trip_and_wrong_password() {
        let env = rsh_base::TestEnv::new(1, 2);
        let a = b"first entry".to_vec();
        let b = vec![0u8, 1, 2, 255];
        let zip = write_encrypted(
            &[("a.bin".into(), &a), ("b.bin".into(), &b)],
            "infected",
            &env,
        )
        .unwrap();
        assert!(!zip.windows(a.len()).any(|w| w == a.as_slice()));
        let back = read_encrypted(&zip, "infected").unwrap();
        assert_eq!(back, vec![("a.bin".to_owned(), a), ("b.bin".to_owned(), b)]);
        assert!(read_encrypted(&zip, "wrong").is_none());
        assert_eq!(write_encrypted(&[], "", &env), Err(ZipError::BadPassword));
        assert_eq!(write_encrypted(&[], "é", &env), Err(ZipError::BadPassword));
    }
}
