//! Descriptors 3 to 9: what `exec 3>file` opens, `>&3` writes to and `<&3` reads from.
//! Descriptors 0 to 2 are the command's [`Routing`](super::engine::Routing).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::engine::{Dest, ShellEngine};
use crate::engine::{Response, Stream};

/// What an open descriptor leads to.
#[derive(Clone, Debug)]
pub(super) enum Fd {
    /// A standard stream, or nowhere, as it was duplicated.
    Stream(Dest),
    /// Output appended to a file.
    File(String),
    /// Input: the data and how much of it has been read.
    Input(Arc<Vec<u8>>, usize),
}

/// The open descriptors. There are at most seven: their numbers are single digits.
pub(super) type Fds = BTreeMap<u8, Fd>;

/// Descriptors a command opens (`Some`) or closes (`None`), in order.
pub(super) type FdChanges = Vec<(u8, Option<Fd>)>;

impl ShellEngine {
    /// Descriptor `n` as a command with these changes sees it.
    pub(super) fn descriptor<'a>(&'a self, changes: &'a FdChanges, n: u8) -> Option<&'a Fd> {
        match changes.iter().rev().find(|c| c.0 == n) {
            Some((_, fd)) => fd.as_ref(),
            None => self.fds.get(&n),
        }
    }

    /// Applies a command's changes for as long as it runs; returns what
    /// [`Self::restore_fds`] puts back. `d1` and `d2` are where the command's own output
    /// goes: a duplicate of a stream that is redirected afterwards keeps the old one.
    pub(super) fn apply_fds(&mut self, changes: FdChanges, d1: Dest, d2: Dest) -> FdChanges {
        let mut saved = Vec::new();
        for (n, fd) in changes {
            let fd = fd.map(|fd| match fd {
                Fd::Stream(Dest::Stdout) if d1 != Dest::Stdout => {
                    Fd::Stream(Dest::Direct(Stream::Stdout))
                }
                Fd::Stream(Dest::Stderr) if d2 != Dest::Stderr => {
                    Fd::Stream(Dest::Direct(Stream::Stderr))
                }
                other => other,
            });
            let old = match fd {
                Some(fd) => self.fds.insert(n, fd),
                None => self.fds.remove(&n),
            };
            saved.push((n, old));
        }
        saved
    }

    pub(super) fn restore_fds(&mut self, saved: FdChanges) {
        for (n, fd) in saved.into_iter().rev() {
            match fd {
                Some(fd) => self.fds.insert(n, fd),
                None => self.fds.remove(&n),
            };
        }
    }

    /// Makes what is left of input descriptor `n` the standard input; true when done, and
    /// then [`Self::pop_fd_input`] must follow.
    pub(super) fn push_fd_input(&mut self, n: u8) -> bool {
        let Some(Fd::Input(data, pos)) = self.fds.get(&n) else {
            return false;
        };
        self.stdin_stack.push((Arc::clone(data), *pos));
        true
    }

    /// Remembers how far descriptor `n` was read. `depth` is the stack's size before the
    /// matching [`Self::push_fd_input`].
    pub(super) fn pop_fd_input(&mut self, n: u8, depth: usize) {
        self.stdin_stack.truncate(depth.saturating_add(1));
        if let Some((data, pos)) = self.stdin_stack.pop()
            && let Some(Fd::Input(held, at)) = self.fds.get_mut(&n)
            && Arc::ptr_eq(held, &data)
        {
            *at = pos;
        }
    }

    /// Writes to a stream as it was before any capture or later redirection.
    pub(super) fn emit_direct(&mut self, out: &mut Response, s: Stream, bytes: &[u8]) {
        if self.capture == 0 {
            out.push(s, bytes, 0, self.ctx.limits.max_output_bytes);
        } else if self.ctx.meter.build(bytes.len()) {
            self.escaped.push((s, bytes.to_vec()));
        }
    }

    /// Hands what was written past a capture to the response, once outside every capture.
    pub(super) fn flush_escaped(&mut self, out: &mut Response) {
        if self.capture == 0 {
            for (s, bytes) in std::mem::take(&mut self.escaped) {
                out.push(s, &bytes, 0, self.ctx.limits.max_output_bytes);
            }
        }
    }
}
