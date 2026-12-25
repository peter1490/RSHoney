//! Reassembles what a client types from its keyboard input events, so that a password
//! entered at a server's own login window is captured like one sent in the Client Info PDU.
//!
//! This is telemetry only and changes nothing on the wire. Scancodes are read with the US
//! layout whatever layout the client declared; the input events themselves are reported
//! unchanged, so nothing is lost when a guess is wrong.

use crate::codec::activation::{InputEvent, KBDFLAGS_RELEASE};

/// Longest field kept; further characters are dropped.
const MAX_FIELD_CHARS: usize = 256;
/// Fields kept; with more, the oldest are dropped.
const MAX_FIELDS: usize = 4;

const KBDFLAGS_EXTENDED: u16 = 0x0100;
const SCANCODE_BACKSPACE: u16 = 0x0E;
const SCANCODE_TAB: u16 = 0x0F;
const SCANCODE_ENTER: u16 = 0x1C;
const SCANCODE_LEFT_SHIFT: u16 = 0x2A;
const SCANCODE_RIGHT_SHIFT: u16 = 0x36;
const SCANCODE_CAPS_LOCK: u16 = 0x3A;
/// `TS_SYNC_CAPS_LOCK`.
const SYNC_CAPS_LOCK: u32 = 0x0004;

/// The text typed so far.
#[derive(Debug, Default)]
pub(crate) struct Typed {
    fields: Vec<String>,
    current: String,
    left_shift: bool,
    right_shift: bool,
    caps: bool,
}

/// Characters of the US layout: scancode, plain, shifted.
const US: &[(u16, char, char)] = &[
    (0x02, '1', '!'),
    (0x03, '2', '@'),
    (0x04, '3', '#'),
    (0x05, '4', '$'),
    (0x06, '5', '%'),
    (0x07, '6', '^'),
    (0x08, '7', '&'),
    (0x09, '8', '*'),
    (0x0A, '9', '('),
    (0x0B, '0', ')'),
    (0x0C, '-', '_'),
    (0x0D, '=', '+'),
    (0x10, 'q', 'Q'),
    (0x11, 'w', 'W'),
    (0x12, 'e', 'E'),
    (0x13, 'r', 'R'),
    (0x14, 't', 'T'),
    (0x15, 'y', 'Y'),
    (0x16, 'u', 'U'),
    (0x17, 'i', 'I'),
    (0x18, 'o', 'O'),
    (0x19, 'p', 'P'),
    (0x1A, '[', '{'),
    (0x1B, ']', '}'),
    (0x1E, 'a', 'A'),
    (0x1F, 's', 'S'),
    (0x20, 'd', 'D'),
    (0x21, 'f', 'F'),
    (0x22, 'g', 'G'),
    (0x23, 'h', 'H'),
    (0x24, 'j', 'J'),
    (0x25, 'k', 'K'),
    (0x26, 'l', 'L'),
    (0x27, ';', ':'),
    (0x28, '\'', '"'),
    (0x29, '`', '~'),
    (0x2B, '\\', '|'),
    (0x2C, 'z', 'Z'),
    (0x2D, 'x', 'X'),
    (0x2E, 'c', 'C'),
    (0x2F, 'v', 'V'),
    (0x30, 'b', 'B'),
    (0x31, 'n', 'N'),
    (0x32, 'm', 'M'),
    (0x33, ',', '<'),
    (0x34, '.', '>'),
    (0x35, '/', '?'),
    (0x39, ' ', ' '),
];

impl Typed {
    /// Takes one event. Returns the fields, `TAB`-separated as typed, when `ENTER` ends them.
    pub(crate) fn push(&mut self, event: InputEvent) -> Option<Vec<String>> {
        match event {
            InputEvent::Scancode { flags, code } => self.scancode(flags, code),
            InputEvent::Unicode { flags, code } if flags & KBDFLAGS_RELEASE == 0 => match code {
                0x08 => {
                    self.current.pop();
                    None
                }
                0x09 => {
                    self.next_field();
                    None
                }
                0x0A | 0x0D => self.submit(),
                _ => {
                    if let Some(c) = char::from_u32(u32::from(code)).filter(|c| !c.is_control()) {
                        self.put(c);
                    }
                    None
                }
            },
            InputEvent::Sync { toggle_flags } => {
                self.caps = toggle_flags & SYNC_CAPS_LOCK != 0;
                self.left_shift = false;
                self.right_shift = false;
                None
            }
            _ => None,
        }
    }

    fn scancode(&mut self, flags: u16, code: u16) -> Option<Vec<String>> {
        let pressed = flags & KBDFLAGS_RELEASE == 0;
        let extended = flags & KBDFLAGS_EXTENDED != 0;
        match code {
            SCANCODE_LEFT_SHIFT if !extended => self.left_shift = pressed,
            SCANCODE_RIGHT_SHIFT if !extended => self.right_shift = pressed,
            _ if !pressed => {}
            SCANCODE_ENTER => return self.submit(),
            _ if extended => {}
            SCANCODE_CAPS_LOCK => self.caps = !self.caps,
            SCANCODE_BACKSPACE => {
                self.current.pop();
            }
            SCANCODE_TAB => self.next_field(),
            _ => {
                if let Some(&(_, plain, shifted)) = US.iter().find(|k| k.0 == code) {
                    let shift = self.left_shift || self.right_shift;
                    let upper = if plain.is_ascii_alphabetic() {
                        shift != self.caps
                    } else {
                        shift
                    };
                    self.put(if upper { shifted } else { plain });
                }
            }
        }
        None
    }

    fn put(&mut self, c: char) {
        if self.current.chars().count() < MAX_FIELD_CHARS {
            self.current.push(c);
        }
    }

    fn next_field(&mut self) {
        if self.fields.len() >= MAX_FIELDS {
            self.fields.remove(0);
        }
        self.fields.push(std::mem::take(&mut self.current));
    }

    fn submit(&mut self) -> Option<Vec<String>> {
        self.next_field();
        let fields = std::mem::take(&mut self.fields);
        fields.iter().any(|f| !f.is_empty()).then_some(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap(t: &mut Typed, code: u16) -> Option<Vec<String>> {
        let out = t.push(InputEvent::Scancode { flags: 0, code });
        t.push(InputEvent::Scancode {
            flags: KBDFLAGS_RELEASE,
            code,
        });
        out
    }

    #[test]
    fn two_fields_with_shift_caps_and_backspace() {
        let mut t = Typed::default();
        for code in [0x24, 0x1F, 0x32, 0x17, 0x14, 0x23, SCANCODE_TAB] {
            assert_eq!(tap(&mut t, code), None);
        }
        t.push(InputEvent::Scancode {
            flags: 0,
            code: SCANCODE_LEFT_SHIFT,
        });
        tap(&mut t, 0x1F); // S
        tap(&mut t, 0x02); // !
        t.push(InputEvent::Scancode {
            flags: KBDFLAGS_RELEASE,
            code: SCANCODE_LEFT_SHIFT,
        });
        tap(&mut t, SCANCODE_CAPS_LOCK);
        tap(&mut t, 0x16); // U
        tap(&mut t, 0x03); // 2: caps lock does not shift digits
        tap(&mut t, 0x32);
        tap(&mut t, SCANCODE_BACKSPACE);
        assert_eq!(
            tap(&mut t, SCANCODE_ENTER),
            Some(vec!["jsmith".to_owned(), "S!U2".to_owned()])
        );
        assert_eq!(tap(&mut t, SCANCODE_ENTER), None, "nothing left to submit");
    }

    #[test]
    fn unicode_events_and_bounds() {
        let mut t = Typed::default();
        for _ in 0..MAX_FIELD_CHARS + 10 {
            t.push(InputEvent::Unicode {
                flags: 0,
                code: 0x00E9,
            });
        }
        for _ in 0..MAX_FIELDS * 3 {
            tap(&mut t, SCANCODE_TAB);
        }
        t.push(InputEvent::Unicode {
            flags: 0,
            code: u16::from(b'x'),
        });
        t.push(InputEvent::Unicode {
            flags: 0,
            code: 0xD800,
        });
        let fields = t
            .push(InputEvent::Unicode {
                flags: 0,
                code: 0x0D,
            })
            .unwrap();
        assert!(fields.len() <= MAX_FIELDS);
        assert_eq!(fields.last().map(String::as_str), Some("x"));
    }
}
