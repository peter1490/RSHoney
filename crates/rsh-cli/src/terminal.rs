//! Echo off while a secret is typed, restored when dropped. A run stopped by a signal during
//! the prompt leaves the terminal as it was at that moment (`stty echo` brings it back).

use std::io;

/// Keeps the echo of standard input off until dropped.
pub(crate) struct EchoOff {
    #[cfg(unix)]
    previous: Option<rustix::termios::Termios>,
}

impl EchoOff {
    /// Turns echo off when standard input is a terminal (otherwise nothing is echoed to begin
    /// with).
    #[cfg(unix)]
    pub(crate) fn new() -> io::Result<Self> {
        use std::io::IsTerminal;

        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Ok(Self { previous: None });
        }
        let previous = tcgetattr(&stdin)?;
        let mut quiet = previous.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&stdin, OptionalActions::Flush, &quiet)?;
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

impl Drop for EchoOff {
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
