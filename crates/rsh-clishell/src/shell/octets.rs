//! Shell values are bytes. They are kept in `String`s under a lossless escape, so that what a
//! command substitution or `read` took in comes out of an expansion unchanged: a byte that is
//! not part of valid UTF-8 is held as one character of a private-use block, `U+F780` to
//! `U+F7FF`. Text from the input that uses that block itself is escaped byte by byte, so the
//! two cannot be confused.
//!
//! Valid UTF-8 outside the block is stored as it is, which is nearly all text. Such a byte
//! counts as one character (`${#x}`, `${x:1}`), and events that show a value show its
//! escaped form.

use std::borrow::Cow;

/// The character standing for byte `b` is `BASE + b`.
const BASE: u32 = 0xF700;

fn is_escape(c: char) -> bool {
    ('\u{F780}'..='\u{F7FF}').contains(&c)
}

fn escape(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        // Every byte reaching here is 0x80 or above: ASCII is always valid UTF-8.
        out.extend(char::from_u32(BASE + u32::from(b)));
    }
}

/// The value that holds `bytes`.
pub(crate) fn decode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        if valid.contains(is_escape) {
            let mut buf = [0u8; 4];
            for c in valid.chars() {
                if is_escape(c) {
                    escape(&mut out, c.encode_utf8(&mut buf).as_bytes());
                } else {
                    out.push(c);
                }
            }
        } else {
            out.push_str(valid);
        }
        escape(&mut out, chunk.invalid());
    }
    out
}

/// The bytes a value holds.
pub(crate) fn encode(s: &str) -> Cow<'_, [u8]> {
    if !s.contains(is_escape) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for c in s.chars() {
        match u8::try_from(u32::from(c).wrapping_sub(BASE)) {
            Ok(b) if is_escape(c) => out.push(b),
            _ => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn invalid_and_private_use_bytes_come_back() {
        let raw: &[u8] = b"\x7fELF\xff\xfe\xef\x9e\x80 caf\xc3\xa9 \xef\x9f\xbf\xef";
        assert_eq!(&*encode(&decode(raw)), raw);
        assert_eq!(decode(b"caf\xc3\xa9"), "café");
        assert_eq!(decode(b"\xff\xfe").chars().count(), 2);
    }

    proptest! {
        #[test]
        fn any_bytes_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
            let value = decode(&bytes);
            prop_assert_eq!(&*encode(&value), bytes.as_slice());
        }

        #[test]
        fn any_pieces_round_trip(
            a in prop::collection::vec(any::<u8>(), 0..40),
            b in prop::collection::vec(any::<u8>(), 0..40),
        ) {
            // Values are concatenated: the joined value holds the joined bytes.
            let joined = decode(&a) + &decode(&b);
            let both = [a, b].concat();
            prop_assert_eq!(&*encode(&joined), both.as_slice());
        }
    }
}
