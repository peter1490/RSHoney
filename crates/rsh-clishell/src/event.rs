//! Typed, serialisable telemetry.
//!
//! Every command line (raw and parsed), mode change, configuration change, file read or
//! written, download and execution attempt, miss, credential and output chunk is reported to
//! a [`ShellObserver`] as an [`EventRecord`]. The caller records the raw byte stream itself by
//! wrapping the I/O; `Output` events are the *logical* transcript (what each command answered,
//! with the delay applied before it and the source of the answer).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rsh_base::{CapturedCredential, Env};
use serde::{Deserialize, Serialize};

use crate::raw::RawText;

/// Which engine a session runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    /// Network-OS CLI emulator.
    Cli,
    /// Unix-like shell emulator.
    Shell,
    /// Windows `cmd.exe` emulator.
    Cmd,
}

/// Where an answer came from (see plan 03 §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseSource {
    /// Dialect data or engine logic over dialect data and persona facts.
    Exact,
    /// Returned by a miss hook that relayed to a real system (twin, lab replay cache).
    Real,
    /// No captured answer: the dialect's generic error was used.
    Degraded,
    /// Generated text (twin-less language model or similar), flagged by the miss hook.
    Synthetic,
}

/// Terminal dimensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

/// Why a command line had no captured answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MissReason {
    /// The command (or keyword) is not in the dialect.
    UnknownCommand,
    /// The command exists but its output was not captured (`miss` action / `kind: miss`).
    NotCaptured,
    /// The command exists but not with these arguments.
    UnsupportedArguments,
    /// Shell syntax the emulator does not implement (`if`, `for`, here-documents…).
    UnsupportedSyntax { construct: String },
    /// A text the engine needed is missing from the dialect.
    MissingText { key: String },
    /// A template failed to render.
    RenderFailed { detail: String },
}

/// Summary of a parsed command line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "engine", rename_all = "snake_case")]
pub enum ParsedLine {
    /// A CLI line resolved against the command tree.
    Cli {
        mode: String,
        /// Canonical keywords and argument names matched, in order.
        path: Vec<String>,
        /// Argument values by name.
        args: Vec<(String, String)>,
        /// `ok`, `invalid`, `ambiguous`, `incomplete`, `empty`, `comment`.
        status: String,
    },
    /// A shell line, as simple commands before expansion.
    Shell {
        commands: Vec<ParsedCommand>,
        /// Set when the line did not parse.
        error: Option<String>,
    },
}

/// One simple command of a shell line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCommand {
    /// Words before expansion (lossy UTF-8).
    pub words: Vec<String>,
    /// Redirections, for example `>>/tmp/x`.
    pub redirections: Vec<String>,
    /// Operator that follows this command: `|`, `&&`, `||`, `;`, `&` or empty.
    pub then: String,
}

/// What caused a file write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteCause {
    Redirect,
    Download,
    Copy,
    Move,
    Touch,
    Mkdir,
    Builtin,
}

/// Session end reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    Logout,
    EndOfInput,
    IdleTimeout,
    CommandLimit,
    IoError,
    ExecComplete,
}

/// Control characters typed by the attacker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Interrupt,
    EndOfFile,
    Suspend,
}

/// One telemetry event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShellEvent {
    SessionStarted {
        engine: EngineKind,
        dialect: String,
        pty: bool,
        term: Option<TermSize>,
        /// Principal the session runs as.
        user: String,
    },
    /// A command line as received and as parsed.
    CommandLine {
        seq: u64,
        raw: RawText,
        parsed: ParsedLine,
        /// Mode (CLI) or working directory (shell) when the line was entered.
        context: String,
    },
    /// One chunk of the answer to command line `seq`.
    Output {
        seq: u64,
        chunk: u32,
        delay_ms: u64,
        source: ResponseSource,
        /// `stdout` or `stderr`.
        stream: String,
        text: RawText,
    },
    ModeChanged {
        from: String,
        to: String,
        depth: usize,
    },
    ConfigChanged {
        path: Vec<String>,
        op: String,
        old: Option<serde_json::Value>,
        new: Option<serde_json::Value>,
    },
    /// A secret typed at a prompt (`enable` password, `sudo`…).
    Credential {
        context: String,
        credential: CapturedCredential,
        accepted: bool,
    },
    FileRead {
        path: String,
        bytes: u64,
    },
    FileWritten {
        path: String,
        /// Length of the whole file after the write.
        bytes: u64,
        /// Hex SHA-256 of the whole file; empty when it could not be read back.
        sha256: String,
        cause: WriteCause,
    },
    FileDeleted {
        path: String,
    },
    FileModeChanged {
        path: String,
        mode: u32,
    },
    DirectoryChanged {
        from: String,
        to: String,
    },
    DownloadAttempt {
        tool: String,
        argv: Vec<String>,
        url: String,
        /// `fetched`, `http_error`, `resolve_failed`, `connection_refused`, `timed_out`,
        /// `unsupported`, `bad_url`.
        outcome: String,
        status: Option<u16>,
        bytes: Option<u64>,
        sha256: Option<String>,
        saved_as: Option<String>,
    },
    ExecutionAttempt {
        path: String,
        argv: Vec<String>,
        sha256: Option<String>,
        /// `script`, `elf`, `other`.
        kind: String,
        /// ELF machine or script interpreter, when known.
        detail: Option<String>,
        /// `interpreted`, `outcome`, `hook_output`, `not_found`, `denied`.
        outcome: String,
    },
    Miss {
        seq: u64,
        reason: MissReason,
        context: String,
        raw: RawText,
        answered: ResponseSource,
    },
    /// The session received an answer the attacker may notice as wrong.
    Degraded {
        reason: String,
    },
    HoneytokenServed {
        placement: String,
        seq: u64,
    },
    Signal {
        kind: SignalKind,
    },
    WindowChanged {
        size: TermSize,
    },
    /// Malformed input, limit reached, render failure: anything worth a look.
    Anomaly {
        kind: String,
        detail: String,
    },
    SessionEnded {
        reason: EndReason,
        commands: u64,
        degraded: bool,
        synthetic: bool,
    },
}

/// An event with its envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub decoy_id: String,
    pub session_id: String,
    /// Monotonic per session, from 0.
    pub seq: u64,
    /// Milliseconds since the session started (from [`Env::monotonic`]).
    pub at_ms: u64,
    pub event: ShellEvent,
}

/// Receives events. Implemented by the farm (bus publisher) and by tests.
pub trait ShellObserver: Send + Sync {
    fn on_event(&self, record: &EventRecord);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl ShellObserver for NullObserver {
    fn on_event(&self, _record: &EventRecord) {}
}

/// Keeps every event in memory (tests, replay tooling).
#[derive(Debug, Default)]
pub struct CollectingObserver {
    events: Mutex<Vec<EventRecord>>,
}

impl CollectingObserver {
    /// A snapshot of the events so far.
    pub fn records(&self) -> Vec<EventRecord> {
        self.events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Just the events, without envelopes.
    pub fn events(&self) -> Vec<ShellEvent> {
        self.records().into_iter().map(|r| r.event).collect()
    }
}

impl ShellObserver for CollectingObserver {
    fn on_event(&self, record: &EventRecord) {
        self.events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(record.clone());
    }
}

/// Stamps and forwards events for one session.
pub struct Emitter {
    observer: Arc<dyn ShellObserver>,
    env: Arc<dyn Env>,
    decoy_id: String,
    session_id: String,
    start: std::time::Duration,
    seq: AtomicU64,
}

impl std::fmt::Debug for Emitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emitter")
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl Emitter {
    /// An emitter for one session.
    pub fn new(
        observer: Arc<dyn ShellObserver>,
        env: Arc<dyn Env>,
        decoy_id: &str,
        session_id: &str,
    ) -> Self {
        let start = env.monotonic();
        Self {
            observer,
            env,
            decoy_id: decoy_id.to_owned(),
            session_id: session_id.to_owned(),
            start,
            seq: AtomicU64::new(0),
        }
    }

    /// Milliseconds since the session started.
    pub fn elapsed_ms(&self) -> u64 {
        let d = self.env.monotonic().saturating_sub(self.start);
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    /// Emits `event`.
    pub fn emit(&self, event: ShellEvent) {
        let record = EventRecord {
            decoy_id: self.decoy_id.clone(),
            session_id: self.session_id.clone(),
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            at_ms: self.elapsed_ms(),
            event,
        };
        tracing::trace!(seq = record.seq, "clishell event");
        self.observer.on_event(&record);
    }
}
