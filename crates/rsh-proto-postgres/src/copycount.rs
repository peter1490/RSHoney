//! Row counting over `COPY … FROM STDIN` data, streamed in pieces of any size with constant
//! memory: text and CSV lines (the `\.` end marker is not a row; CSV quotes may hold line
//! breaks) and the binary format's tuples (signature, flags, header extension, then a field
//! count and length-prefixed fields per tuple, `-1` as the trailer).

/// Binary COPY signature.
const SIGNATURE: &[u8; 11] = b"PGCOPY\n\xff\r\n\0";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Bin {
    Signature(usize),
    Flags,
    ExtLen,
    Ext(u64),
    Tuple,
    FieldLen(u16),
    Field(u64, u16),
    Done,
    Invalid,
}

/// A streaming row counter.
#[derive(Clone, Debug)]
pub(crate) struct RowCounter {
    rows: u64,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    Text {
        csv: bool,
        quoted: bool,
        /// Bytes of the current line so far (saturating) and its first bytes.
        len: usize,
        head: [u8; 3],
    },
    Binary {
        state: Bin,
        acc: [u8; 4],
        have: usize,
    },
}

impl RowCounter {
    /// A counter for text (`csv`: CSV quoting) or binary data.
    pub(crate) fn new(binary: bool, csv: bool) -> Self {
        let kind = if binary {
            Kind::Binary {
                state: Bin::Signature(0),
                acc: [0; 4],
                have: 0,
            }
        } else {
            Kind::Text {
                csv,
                quoted: false,
                len: 0,
                head: [0; 3],
            }
        };
        Self { rows: 0, kind }
    }

    /// Rows seen so far (a final text line without a line break counts once finished).
    pub(crate) fn rows(&self) -> u64 {
        self.rows
    }

    /// The binary stream broke its format (rows stop being counted).
    pub(crate) fn invalid(&self) -> bool {
        matches!(
            self.kind,
            Kind::Binary {
                state: Bin::Invalid,
                ..
            }
        )
    }

    /// Ends the stream: counts a last text line without a line break.
    pub(crate) fn finish(&mut self) -> u64 {
        if let Kind::Text { len, head, .. } = &mut self.kind {
            if *len > 0 && !is_end_marker(head, *len) {
                self.rows = self.rows.saturating_add(1);
            }
            *len = 0;
        }
        self.rows
    }

    /// Feeds data.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        match &mut self.kind {
            Kind::Text {
                csv,
                quoted,
                len,
                head,
            } => {
                for &b in data {
                    if *csv && b == b'"' {
                        *quoted = !*quoted;
                    }
                    if b == b'\n' && !*quoted {
                        if !is_end_marker(head, *len) {
                            self.rows = self.rows.saturating_add(1);
                        }
                        *len = 0;
                        continue;
                    }
                    if let Some(h) = head.get_mut(*len) {
                        *h = b;
                    }
                    *len = len.saturating_add(1);
                }
            }
            Kind::Binary { state, acc, have } => {
                let mut i = 0usize;
                while i < data.len() {
                    match state {
                        Bin::Done | Bin::Invalid => return,
                        Bin::Signature(n) => {
                            let want = SIGNATURE.get(*n).copied();
                            if data.get(i).copied() != want {
                                *state = Bin::Invalid;
                                return;
                            }
                            i += 1;
                            *n += 1;
                            if *n == SIGNATURE.len() {
                                *state = Bin::Flags;
                            }
                        }
                        Bin::Ext(left) => {
                            let k =
                                (data.len() - i).min(usize::try_from(*left).unwrap_or(usize::MAX));
                            i += k;
                            *left -= k as u64;
                            if *left == 0 {
                                *state = Bin::Tuple;
                            }
                        }
                        Bin::Field(left, fields) => {
                            let k =
                                (data.len() - i).min(usize::try_from(*left).unwrap_or(usize::MAX));
                            i += k;
                            *left -= k as u64;
                            if *left == 0 {
                                *state = next_field(*fields);
                            }
                        }
                        Bin::Flags | Bin::ExtLen | Bin::Tuple | Bin::FieldLen(_) => {
                            let need = if matches!(state, Bin::Tuple) { 2 } else { 4 };
                            if let (Some(a), Some(&b)) = (acc.get_mut(*have), data.get(i)) {
                                *a = b;
                            }
                            *have += 1;
                            i += 1;
                            if *have < need {
                                continue;
                            }
                            *have = 0;
                            let word = i32::from_be_bytes(*acc);
                            let half = i16::from_be_bytes([acc[0], acc[1]]);
                            *state = match state {
                                Bin::Flags => Bin::ExtLen,
                                Bin::ExtLen => match u64::try_from(word) {
                                    Ok(0) => Bin::Tuple,
                                    Ok(n) => Bin::Ext(n),
                                    Err(_) => Bin::Invalid,
                                },
                                Bin::Tuple => match half {
                                    -1 => Bin::Done,
                                    n if n < 0 => Bin::Invalid,
                                    n => {
                                        self.rows = self.rows.saturating_add(1);
                                        next_field(u16::try_from(n).unwrap_or(0).saturating_add(1))
                                    }
                                },
                                Bin::FieldLen(fields) => match word {
                                    -1 => next_field(*fields),
                                    n if n < 0 => Bin::Invalid,
                                    0 => next_field(*fields),
                                    n => Bin::Field(u64::try_from(n).unwrap_or(0), *fields),
                                },
                                _ => Bin::Invalid,
                            };
                        }
                    }
                }
            }
        }
    }
}

/// After a field: the next field length, or the next tuple when none is left. `fields` counts
/// the fields still to read, plus one.
fn next_field(fields: u16) -> Bin {
    match fields.saturating_sub(1) {
        0 => Bin::Tuple,
        n => Bin::FieldLen(n),
    }
}

/// The line read so far is `\.` (optionally followed by a carriage return).
fn is_end_marker(head: &[u8; 3], len: usize) -> bool {
    matches!(
        (len, head),
        (2, [b'\\', b'.', _]) | (3, [b'\\', b'.', b'\r'])
    )
}
