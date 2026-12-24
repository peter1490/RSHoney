//! Windows code page 1252, the code page of the single-byte columns under the default
//! collation of SQL Server (`SQL_Latin1_General_CP1_CI_AS`). Other collations are not told
//! apart: their text goes through this page too.

/// What the bytes 0x80 to 0x9F stand for. The five the page leaves undefined keep their own
/// number, so that decoding and encoding give the bytes back.
const HIGH: [char; 32] = [
    '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}', '\u{8F}',
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}', '\u{178}',
];

/// The text of `bytes`.
pub(crate) fn decode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            b.checked_sub(0x80)
                .and_then(|i| HIGH.get(usize::from(i)).copied())
                .unwrap_or_else(|| char::from(b))
        })
        .collect()
}

/// `text` in this page; `?` stands for a character it does not have.
pub(crate) fn encode(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| match u8::try_from(u32::from(c)) {
            Ok(b) if !(0x80..0xA0).contains(&b) => b,
            _ => HIGH
                .iter()
                .zip(0x80u8..)
                .find_map(|(&h, b)| (h == c).then_some(b))
                .unwrap_or(b'?'),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_comes_back() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(encode(&decode(&all)), all);
    }

    #[test]
    fn characters_of_the_page_and_others() {
        assert_eq!(encode("\u{20AC}\u{e9}\u{142}a"), [0x80, 0xE9, b'?', b'a']);
        assert_eq!(decode(&[0x80, 0x9F, 0xFF]), "\u{20AC}\u{178}\u{ff}");
    }
}
