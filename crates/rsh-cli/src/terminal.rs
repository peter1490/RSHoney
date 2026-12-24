//! Secret prompts: what is typed is not shown, and the terminal is put back when the prompt
//! ends, Ctrl-C and Ctrl-\ included.
//!
//! While a prompt is open the kernel neither echoes, nor edits the line, nor turns keys into
//! signals: `rsh` reads Ctrl-C itself, so it can restore the terminal before it stops. A signal
//! another process sends (`kill`, a closed session) is not caught and leaves the terminal as it
//! is at that moment (`stty sane` brings it back).

use std::io::{self, BufRead};

use zeroize::Zeroizing;

/// The keys a prompt acts on (the usual control characters of a terminal).
const INTERRUPT: u8 = 0x03;
const QUIT: u8 = 0x1c;
const END_OF_INPUT: u8 = 0x04;
const ERASE: u8 = 0x7f;
const BACKSPACE: u8 = 0x08;
const KILL_LINE: u8 = 0x15;
/// Most bytes read for one line: what is typed past the limit is still read (so that the rest
/// of a secret does not reach the next reader of the terminal), up to this.
const MAX_LINE_BYTES: usize = 1 << 20;

/// Why no line was read.
#[derive(Debug)]
pub(crate) enum LineError {
    /// Ctrl-C or Ctrl-\.
    Interrupted,
    /// Longer than the limit.
    TooLong,
    /// The input cannot be read, or is not UTF-8.
    Io(io::ErrorKind),
}

/// One line typed at a prompt, without its line feed: Backspace erases a character, Ctrl-U the
/// line, Ctrl-D on an empty line ends the input. At most `limit` bytes.
pub(crate) fn read_secret_line(
    input: &mut dyn BufRead,
    limit: usize,
) -> Result<Zeroizing<String>, LineError> {
    // Never grown past the capacity: no copy of the secret is left behind by a reallocation.
    let mut line = Zeroizing::new(Vec::<u8>::with_capacity(limit.min(MAX_LINE_BYTES)));
    let mut too_long = false;
    for _ in 0..MAX_LINE_BYTES {
        let byte = match input.fill_buf() {
            Ok(chunk) => chunk.first().copied(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(LineError::Io(e.kind())),
        };
        let Some(byte) = byte else { break };
        input.consume(1);
        match byte {
            b'\n' => break,
            INTERRUPT | QUIT => return Err(LineError::Interrupted),
            END_OF_INPUT if line.is_empty() => break,
            END_OF_INPUT => {}
            ERASE | BACKSPACE => {
                // The whole last character: its continuation bytes, then its first byte.
                while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
            }
            KILL_LINE => {
                line.clear();
                too_long = false;
            }
            b if line.len() < limit => line.push(b),
            _ => too_long = true,
        }
    }
    if too_long {
        return Err(LineError::TooLong);
    }
    match std::str::from_utf8(&line) {
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        Err(_) => Err(LineError::Io(io::ErrorKind::InvalidData)),
    }
}

/// Keeps the terminal of standard input silent (see the module) until dropped.
pub(crate) struct Silent {
    #[cfg(unix)]
    previous: Option<rustix::termios::Termios>,
}

impl Silent {
    /// Silences standard input when it is a terminal (otherwise nothing is echoed to begin
    /// with).
    #[cfg(unix)]
    pub(crate) fn new() -> io::Result<Self> {
        use std::io::IsTerminal;

        use rustix::termios::{
            InputModes, LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
        };

        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Ok(Self { previous: None });
        }
        let previous = tcgetattr(&stdin)?;
        let mut silent = previous.clone();
        silent.local_modes.remove(
            LocalModes::ECHO
                | LocalModes::ECHONL
                | LocalModes::ICANON
                | LocalModes::ISIG
                | LocalModes::IEXTEN,
        );
        // Enter is a line feed, whatever the terminal was set to.
        silent.input_modes.insert(InputModes::ICRNL);
        // A read returns as soon as one byte is there.
        silent.special_codes[SpecialCodeIndex::VMIN] = 1;
        silent.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(&stdin, OptionalActions::Flush, &silent)?;
        Ok(Self {
            previous: Some(previous),
        })
    }

    /// Echo cannot be turned off portably here: refuse the prompt.
    #[cfg(not(unix))]
    pub(crate) fn new() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secret prompts are supported on Unix only",
        ))
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(previous) = &self.previous {
            let _ = rustix::termios::tcsetattr(
                io::stdin(),
                rustix::termios::OptionalActions::Flush,
                previous,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(typed: &[u8]) -> Result<String, LineError> {
        read_secret_line(&mut &typed[..], 8).map(|s| s.to_string())
    }

    #[test]
    fn a_line_is_edited_like_a_terminal_would() {
        for (typed, line) in [
            (&b"secret\nnext\n"[..], "secret"),
            (b"secreX\x7ft\n", "secret"),
            (b"ab\x08c\n", "ac"),
            // A two-byte character is erased whole.
            ("a\u{e9}\u{7f}b\n".as_bytes(), "ab"),
            (b"\x7fab\n", "ab"),
            (b"junk\x15pw\n", "pw"),
            (b"p\x04w\n", "pw"),
            (b"\x04pw\n", ""),
            (b"pw", "pw"),
            (b"", ""),
        ] {
            assert_eq!(read(typed).ok().as_deref(), Some(line), "{typed:?}");
        }
        for typed in [&b"pw\x03more\n"[..], b"\x1c", b"123456789012\x03"] {
            assert!(
                matches!(read(typed), Err(LineError::Interrupted)),
                "{typed:?}"
            );
        }
        assert!(matches!(
            read(b"\xff\n"),
            Err(LineError::Io(io::ErrorKind::InvalidData))
        ));
    }

    #[test]
    fn a_line_past_the_limit_is_refused_whole() {
        let mut input = &b"abcdefghij\nnext\n"[..];
        assert!(matches!(
            read_secret_line(&mut input, 8),
            Err(LineError::TooLong)
        ));
        // Nothing of the long line is left for the next reader.
        assert_eq!(input, b"next\n");
        assert_eq!(read(b"abcdefghij\x15ok\n").ok().as_deref(), Some("ok"));
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_give_a_bounded_line_or_an_error(
            typed in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256),
            limit in 0usize..64,
        ) {
            if let Ok(line) = read_secret_line(&mut &typed[..], limit) {
                proptest::prop_assert!(line.len() <= limit);
                proptest::prop_assert!(!line.contains('\n'));
            }
        }
    }
}
