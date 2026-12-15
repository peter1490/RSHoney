//! What runs after login: a byte stream in each direction plus terminal notifications.
//!
//! The engine keeps option processing, `IAC` escaping, output conversion and (in line mode)
//! echo and line editing; a backend only sees clean data.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rsh_base::{BoxFuture, ConnInfo};
use tokio::sync::mpsc;

use crate::subneg::EnvVar;

/// Input handed to the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendInput {
    /// Raw data (raw input mode), at most `limits.backend_chunk` bytes.
    Data(Bytes),
    /// A complete edited line without terminator (line input mode).
    Line(Bytes),
    /// The client's window size changed.
    WindowSize {
        /// Columns.
        cols: u16,
        /// Rows.
        rows: u16,
    },
    /// The client announced a terminal type.
    TerminalType(String),
    /// `IAC IP`.
    Interrupt,
    /// `IAC BRK`.
    Break,
    /// `IAC EOF`.
    EndOfFile,
    /// The client closed its side.
    Eof,
}

/// Facts the backend starts with.
#[derive(Clone, Debug)]
pub struct BackendContext {
    /// The connection.
    pub conn: ConnInfo,
    /// Principal the session runs as.
    pub principal: String,
    /// User name typed at login, if any (lossy UTF-8).
    pub username: Option<String>,
    /// Last terminal type announced.
    pub terminal_type: Option<String>,
    /// Last window size `(cols, rows)`.
    pub window: Option<(u16, u16)>,
    /// Environment entries the client sent.
    pub environment: Vec<EnvVar>,
}

/// The backend's ends of the two channels.
#[derive(Debug)]
pub struct BackendIo {
    /// Input from the client. `None` once the engine stops.
    pub input: mpsc::Receiver<BackendInput>,
    /// Output to the client (converted and escaped by the engine).
    pub output: mpsc::Sender<Bytes>,
}

/// How a backend ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendExit {
    /// The session ended normally (for example `exit`).
    Closed,
    /// The backend refused the session.
    Refused,
    /// The backend failed.
    Error(String),
}

/// A session behind the login. The future is polled by the engine's own loop and dropped when
/// the connection ends.
pub trait SessionBackend: Send + Sync + 'static {
    /// Runs one session.
    fn run(&self, ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit>;
}

/// A backend that writes `message` and ends at once.
#[derive(Clone, Debug, Default)]
pub struct RefusingBackend {
    /// Bytes written before closing (may be empty).
    pub message: Bytes,
}

impl SessionBackend for RefusingBackend {
    fn run(&self, _ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit> {
        let msg = self.message.clone();
        Box::pin(async move {
            if !msg.is_empty() {
                let _ = io.output.send(msg).await;
            }
            BackendExit::Refused
        })
    }
}

/// A tiny line-oriented test backend: writes `prompt`, answers each line from a table and
/// records every input. In raw mode it echoes data and splits lines on CR or LF itself.
#[derive(Clone, Debug, Default)]
pub struct ScriptedBackend {
    /// Written at start and after each answer.
    pub prompt: Bytes,
    /// `(line, answer)` pairs.
    pub replies: Vec<(Vec<u8>, Bytes)>,
    /// Answer to any other line.
    pub default_reply: Bytes,
    /// A line that ends the session.
    pub exit_line: Option<Vec<u8>>,
    /// Echo raw data back (raw input mode).
    pub echo_raw: bool,
    /// Every input received, shared with the test.
    pub recorded: Arc<Mutex<Vec<BackendInput>>>,
    /// Contexts the backend was started with.
    pub contexts: Arc<Mutex<Vec<BackendContext>>>,
}

impl ScriptedBackend {
    fn answer(&self, line: &[u8]) -> Option<Bytes> {
        if self.exit_line.as_deref() == Some(line) {
            return None;
        }
        let a = self
            .replies
            .iter()
            .find(|(l, _)| l.as_slice() == line)
            .map(|(_, a)| a.clone())
            .unwrap_or_else(|| self.default_reply.clone());
        let mut out = Vec::with_capacity(a.len().saturating_add(self.prompt.len()));
        out.extend_from_slice(&a);
        out.extend_from_slice(&self.prompt);
        Some(Bytes::from(out))
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SessionBackend for ScriptedBackend {
    fn run(&self, ctx: BackendContext, mut io: BackendIo) -> BoxFuture<'static, BackendExit> {
        let me = self.clone();
        lock(&me.contexts).push(ctx);
        Box::pin(async move {
            if !me.prompt.is_empty() && io.output.send(me.prompt.clone()).await.is_err() {
                return BackendExit::Closed;
            }
            let mut partial: Vec<u8> = Vec::new();
            while let Some(input) = io.input.recv().await {
                {
                    let mut r = lock(&me.recorded);
                    if r.len() < 4096 {
                        r.push(input.clone());
                    }
                }
                let lines: Vec<Vec<u8>> = match input {
                    BackendInput::Line(l) => vec![l.to_vec()],
                    BackendInput::Data(d) => {
                        if me.echo_raw && io.output.send(d.clone()).await.is_err() {
                            return BackendExit::Closed;
                        }
                        let mut done = Vec::new();
                        for &b in d.iter() {
                            if b == b'\r' || b == b'\n' {
                                if !partial.is_empty() || b == b'\r' {
                                    done.push(std::mem::take(&mut partial));
                                }
                            } else if b != 0 && partial.len() < 4096 {
                                partial.push(b);
                            }
                        }
                        done
                    }
                    BackendInput::Eof => return BackendExit::Closed,
                    _ => Vec::new(),
                };
                for l in lines {
                    match me.answer(&l) {
                        Some(a) => {
                            if io.output.send(a).await.is_err() {
                                return BackendExit::Closed;
                            }
                        }
                        None => return BackendExit::Closed,
                    }
                }
            }
            BackendExit::Closed
        })
    }
}
