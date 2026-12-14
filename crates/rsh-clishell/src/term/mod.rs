//! Terminal front end: line discipline, line editor and pager.
//!
//! Everything visible here — which keys do what, the bytes echoed for an erase, the text
//! printed for `^C`, the pager prompt and its erase sequence — is part of the dialect's
//! [`TerminalSpec`]. The editor and pager are synchronous state machines fed one byte at a
//! time, so their behaviour can be tested byte for byte without I/O.

mod editor;
mod pager;
mod spec;

pub use editor::{CompletionResult, EditOutcome, LineAssist, LineEditor, NoAssist};
pub use pager::{Pager, PagerStep};
pub use spec::{
    EditAction, EditorTexts, EofOnEmpty, EofOnNonEmpty, HistorySpec, PagerOther, PagerSpec,
    TerminalSpec, UnknownKey,
};

pub use crate::event::TermSize;

/// Replaces every `\n` in `text` by `newline` (output post-processing of a PTY). A `\r\n`
/// already present is left as is.
pub fn translate_newlines(text: &[u8], newline: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 16);
    let mut prev = 0u8;
    for &b in text {
        if b == b'\n' && prev != b'\r' {
            out.extend_from_slice(newline);
        } else {
            out.push(b);
        }
        prev = b;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_translation() {
        assert_eq!(
            translate_newlines(b"a\nb\r\nc\n", b"\r\n"),
            b"a\r\nb\r\nc\r\n"
        );
        assert_eq!(translate_newlines(b"a\n", b"\n"), b"a\n");
    }
}
