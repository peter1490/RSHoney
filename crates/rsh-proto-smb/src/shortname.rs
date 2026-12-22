//! Generated 8.3 names for `FileAlternateNameInformation` (persona `files.alternate_name`).
//!
//! The `samba_hash2` scheme reproduces the names Samba 4.22.11 (`mangled names`, default
//! `mangling method = hash2`, `mangle prefix = 1`) returns for the names of the case
//! `query_short_names` of `tests/fixtures/captured-samba-4.22.11/behaviour/`. Names come from
//! the filesystem,
//! which may hold names an attacker wrote: everything here is total and allocation-bounded.

use crate::persona::{AlternateNamePersona, ShortNameScheme};

const BASE36: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const FNV1_INIT: u32 = 0xa6b9_3095;
const FNV1_PRIME: u32 = 0x0100_0193;
/// Bytes of the prefix that are hashed (Samba copies it into a 256-byte `fstring`).
const MAX_HASHED: usize = 255;

/// ASCII letters, digits and `_-$~`: the characters an 8.3 name may hold besides the dot.
fn short_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$' | b'~')
}

/// Whether `name` is already a valid 8.3 name: at most 12 bytes, at most 8 before the first
/// dot, 1 to 3 after it, one dot at most, only [`short_char`] characters. `.` and `..` are.
pub(crate) fn is_8_3(name: &str) -> bool {
    if name == "." || name == ".." {
        return true;
    }
    let b = name.as_bytes();
    if b.len() > 12 {
        return false;
    }
    match b.iter().position(|&c| c == b'.') {
        None => {
            if b.len() > 8 {
                return false;
            }
        }
        Some(dot) => {
            let (prefix, rest) = b.split_at(dot);
            let suffix = rest.get(1..).unwrap_or_default();
            if prefix.len() > 8 || suffix.is_empty() || suffix.len() > 3 || suffix.contains(&b'.') {
                return false;
            }
        }
    }
    b.iter().all(|&c| short_char(c) || c == b'.')
}

/// Upper case of one character when it is a single character, otherwise the character.
fn upper_char(c: char) -> char {
    let mut u = c.to_uppercase();
    match (u.next(), u.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

/// 31-bit FNV-1 hash of the upper-cased first [`MAX_HASHED`] bytes of `prefix`.
fn hash(prefix: &str) -> u32 {
    let mut end = prefix.len().min(MAX_HASHED);
    while !prefix.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut v = FNV1_INIT;
    let mut buf = [0u8; 4];
    for c in prefix.get(..end).unwrap_or_default().chars() {
        for &b in upper_char(c).encode_utf8(&mut buf).as_bytes() {
            v = v.wrapping_mul(FNV1_PRIME) ^ u32::from(b);
        }
    }
    v & 0x7fff_ffff
}

/// Samba `hash2` 8.3 name of `name`, keeping `prefix_chars` (1 to 6) leading characters.
pub(crate) fn samba_hash2(name: &str, prefix_chars: u8) -> String {
    if is_8_3(name) {
        return name.to_string();
    }
    let b = name.as_bytes();
    // The extension follows the last dot: 1 to 3 characters, all short characters.
    let dot = b.iter().rposition(|&c| c == b'.').filter(|&d| {
        let ext = b.get(d.saturating_add(1)..).unwrap_or_default();
        let checked = ext.len().min(4);
        (1..4).contains(&checked) && ext.iter().take(checked).all(|&c| short_char(c))
    });
    let prefix_chars = usize::from(prefix_chars.clamp(1, 6));
    let mut out = [b'_'; 8];
    for (i, slot) in out.iter_mut().enumerate().take(prefix_chars) {
        if let Some(&c) = b.get(i).filter(|&&c| short_char(c)) {
            *slot = c.to_ascii_uppercase();
        }
    }
    let hashed = match dot {
        Some(d) => name.get(..d).unwrap_or_default(),
        None => name,
    };
    let mut v = hash(hashed);
    let digit = |v: u32| BASE36.get(usize::try_from(v % 36).unwrap_or(0)).copied();
    out[7] = digit(v).unwrap_or(b'0');
    out[6] = b'~';
    for slot in out.iter_mut().take(6).skip(prefix_chars).rev() {
        v /= 36;
        *slot = digit(v).unwrap_or(b'0');
    }
    let mut s: String = out.iter().map(|&c| char::from(c)).collect();
    if let Some(d) = dot {
        let ext: String = b
            .get(d.saturating_add(1)..)
            .unwrap_or_default()
            .iter()
            .filter(|&&c| short_char(c))
            .take(3)
            .map(|&c| char::from(c.to_ascii_uppercase()))
            .collect();
        if !ext.is_empty() {
            s.push('.');
            s.push_str(&ext);
        }
    }
    s
}

/// Alternate name of a file named `name` (`root` for the share root) under `persona`.
pub(crate) fn alternate_name(persona: &AlternateNamePersona, name: &str, root: bool) -> String {
    if root {
        return persona.root_name.clone();
    }
    match persona.scheme {
        ShortNameScheme::SambaHash2 => samba_hash2(name, persona.prefix_chars),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every name observed on the reference (`allinfo` and `FileAlternateNameInformation`),
    /// with the reference's answer.
    const OBSERVED: &[(&str, &str)] = &[
        ("opening-hours.txt", "ODCU4N~1.TXT"),
        ("Quarterly report 2026.xlsx", "QTBKOK~H"),
        ("brochures", "BNEVKL~O"),
        ("catalogue-2026.txt", "CMPQ4K~R.TXT"),
        ("2026", "2026"),
        ("revenue.csv", "revenue.csv"),
        ("Budget 2026.xlsx", "B1B1IC~R"),
        ("lower.txt", "lower.txt"),
        ("MixedCase.Txt", "MJV4EW~M.TXT"),
        ("abcdefghi.txt", "AV0X4T~Y.TXT"),
        ("a.txtx", "AKSTS0~K"),
        ("a.b.c.txt", "A40DID~R.TXT"),
        (".hidden", "_K2YOL~D"),
        ("x y.txt", "X9DHUH~I.TXT"),
        ("noext", "noext"),
        ("ab+cd.txt", "A4TVE6~2.TXT"),
        ("dir.name.longer", "D697Q5~Q"),
        ("UPPER.TXT", "UPPER.TXT"),
        ("ab~1.txt", "ab~1.txt"),
        ("a.t", "a.t"),
        ("12345678.123", "12345678.123"),
        ("123456789", "11E83H~I"),
        ("Zeta.tar.gz", "ZNFU53~K.GZ"),
        ("e.x_y", "e.x_y"),
        ("Long Directory", "LVP7XJ~Y"),
        (".abc", ".abc"),
        ("x.TxT", "x.TxT"),
        ("\u{e9}t\u{e9}.txt", "_P0232~F.TXT"),
        ("stra\u{df}e.txt", "S21OSW~Y.TXT"),
        ("a b", "A38W04~C"),
        ("\u{e9}.t", "_QFN2U~L.T"),
        ("ab.c d", "AF85RR~H"),
        ("A.B", "A.B"),
        ("~.~", "~.~"),
        ("-$.txt", "-$.txt"),
        ("abcdefgh.ijk", "abcdefgh.ijk"),
        ("abcdefgh", "abcdefgh"),
        ("verylongname.tx", "VPG55T~M.TX"),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt",
            "A6FH36~3.TXT",
        ),
    ];

    #[test]
    fn samba_hash2_matches_the_reference() {
        for (name, want) in OBSERVED {
            assert_eq!(samba_hash2(name, 1), *want, "{name}");
        }
    }

    #[test]
    fn root_and_hostile_names() {
        let p = AlternateNamePersona {
            scheme: ShortNameScheme::SambaHash2,
            prefix_chars: 1,
            root_name: ".".into(),
        };
        assert_eq!(alternate_name(&p, "", true), ".");
        for name in [
            "",
            ".",
            "..",
            "...",
            "....",
            "\u{1F600}",
            "a.\u{e9}",
            ".x",
            "x.",
        ] {
            let s = alternate_name(&p, name, false);
            assert!(s.len() <= 12, "{name:?} -> {s:?}");
        }
        let long = "\u{e9}".repeat(400);
        assert_eq!(samba_hash2(&long, 1).len(), 8);
        assert_eq!(samba_hash2("Budget 2026.xlsx", 6).len(), 8);
    }
}
