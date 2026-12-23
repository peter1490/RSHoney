//! Types shared by the CLI and shell engines and the session.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use minijinja::value::Value;
use rsh_base::{BoxFuture, ConnInfo, Env};
use serde::{Deserialize, Serialize};

use crate::event::{Emitter, MissReason, ResponseSource, ShellEvent, WriteCause};
use crate::hooks::{Hooks, MissContext, MissResponse};
use crate::limits::Limits;
use crate::meter::Meter;
use crate::raw::RawText;
use crate::shell::fs::Appended;
use crate::template::SecretFn;

/// Where a dialect came from. Shown in the console; `verified: false` dialects must not be
/// deployed on a decoy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Provenance {
    /// For example `lab capture 2026-11-30, fgt-vm 7.2.8 build1639`, or
    /// `UNVERIFIED — not captured from a reference system`.
    pub source: String,
    /// Set only by the profile compiler for dialects compiled from captures.
    pub verified: bool,
    pub product: Option<String>,
    pub build: Option<String>,
    pub notes: Option<String>,
}

/// Artificial processing time before an answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timing {
    /// Fixed part, in milliseconds.
    pub ms: u64,
    /// Uniform random extra, in milliseconds.
    pub jitter_ms: u64,
}

impl Timing {
    /// Draws a delay from `env`, capped at `max_ms`.
    pub fn draw(&self, env: &dyn Env, max_ms: u64) -> u64 {
        let jitter = if self.jitter_ms > 0 {
            let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
            r % self.jitter_ms.saturating_add(1)
        } else {
            0
        };
        self.ms.saturating_add(jitter).min(max_ms)
    }
}

/// Output stream of a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// `stdout` or `stderr`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// A piece of output, written after `delay_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputChunk {
    pub delay_ms: u64,
    pub stream: Stream,
    /// Text with `\n` line ends (translated by the terminal when a PTY is present).
    pub bytes: Vec<u8>,
}

/// The answer to one command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub chunks: Vec<OutputChunk>,
    /// The weakest source among the parts of the answer.
    pub source: ResponseSource,
    /// Whether the terminal pager applies.
    pub paged: bool,
    /// End the session after writing.
    pub logout: bool,
    /// Exit status (shell) or 0.
    pub exit_status: i32,
    /// Leading chunks already written to the terminal through [`Interaction::flush`] while
    /// the line ran; the session writes only the rest.
    pub flushed: usize,
    total: usize,
    truncated: bool,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            source: ResponseSource::Exact,
            paged: false,
            logout: false,
            exit_status: 0,
            flushed: 0,
            total: 0,
            truncated: false,
        }
    }
}

fn rank(s: ResponseSource) -> u8 {
    match s {
        ResponseSource::Exact => 0,
        ResponseSource::Real => 1,
        ResponseSource::Synthetic => 2,
        ResponseSource::Degraded => 3,
    }
}

impl Response {
    /// Appends output, enforcing `max` bytes for the whole response. Returns false once
    /// truncated.
    pub fn push(&mut self, stream: Stream, bytes: &[u8], delay_ms: u64, max: usize) -> bool {
        if self.truncated {
            return false;
        }
        let room = max.saturating_sub(self.total);
        let take = bytes.len().min(room);
        if take == 0 && delay_ms == 0 && !bytes.is_empty() {
            self.truncated = true;
            return false;
        }
        let slice = bytes.get(..take).unwrap_or_default();
        self.total += take;
        // A chunk already written by `Interaction::flush` is closed: what follows goes into a
        // new chunk, or the session (which writes only the unflushed chunks) would drop it.
        let last_open = self.chunks.len() > self.flushed;
        match self.chunks.last_mut() {
            Some(last) if last_open && last.stream == stream && delay_ms == 0 => {
                last.bytes.extend_from_slice(slice)
            }
            _ => self.chunks.push(OutputChunk {
                delay_ms,
                stream,
                bytes: slice.to_vec(),
            }),
        }
        if take < bytes.len() {
            self.truncated = true;
            return false;
        }
        true
    }

    /// Whether output was cut at the limit.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Lowers the source to `s` if `s` is weaker.
    pub fn degrade_to(&mut self, s: ResponseSource) {
        if rank(s) > rank(self.source) {
            self.source = s;
        }
    }

    /// Chunks not yet written by [`Interaction::flush`].
    pub fn unflushed(&self) -> &[OutputChunk] {
        self.chunks
            .get(self.flushed.min(self.chunks.len())..)
            .unwrap_or_default()
    }

    /// Sum of the delays of all chunks.
    pub fn total_delay_ms(&self) -> u64 {
        self.chunks
            .iter()
            .map(|c| c.delay_ms)
            .fold(0, u64::saturating_add)
    }

    /// All stdout bytes.
    pub fn stdout(&self) -> Vec<u8> {
        self.stream_bytes(Stream::Stdout)
    }

    /// All stderr bytes.
    pub fn stderr(&self) -> Vec<u8> {
        self.stream_bytes(Stream::Stderr)
    }

    fn stream_bytes(&self, s: Stream) -> Vec<u8> {
        self.chunks
            .iter()
            .filter(|c| c.stream == s)
            .flat_map(|c| c.bytes.iter().copied())
            .collect()
    }
}

/// Lets an engine ask the attacker for more input in the middle of a command (passwords,
/// confirmations).
pub trait Interaction: Send {
    /// Writes `before` (output produced so far), then `prompt`, and reads one line with or
    /// without echo. `None` when no input can be read (closed stream, no PTY…).
    fn ask<'a>(
        &'a mut self,
        before: Vec<OutputChunk>,
        prompt: Vec<u8>,
        echo: bool,
    ) -> BoxFuture<'a, Option<Vec<u8>>>;

    /// Whether [`Interaction::ask`] and [`Interaction::read_input`] write the prompt they
    /// are given. When not (no stream to write to), a command whose prompt is part of its
    /// output keeps it in the answer.
    fn shows_prompts(&self) -> bool {
        true
    }

    /// Writes `chunks` now, honouring their delays, while watching the input for the
    /// interrupt key. The default keeps them in the response, to be written after the line.
    fn flush<'a>(&'a mut self, chunks: &'a [OutputChunk]) -> BoxFuture<'a, FlushResult> {
        let _ = chunks;
        Box::pin(async { FlushResult::Kept })
    }

    /// Reads one line of standard input for a running command (`cat`, `read`): writes
    /// `prompt`, then reads with or without echo. The default has no input.
    fn read_input<'a>(&'a mut self, prompt: Vec<u8>, echo: bool) -> BoxFuture<'a, InputLine> {
        let _ = (prompt, echo);
        Box::pin(async { InputLine::Eof })
    }

    /// The next bytes of the standard input of a command run by
    /// [`crate::ShellSession::exec_with_input`], as they arrive; `None` at its end.
    fn read_bytes<'a>(&'a mut self) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { None })
    }

    /// Whether the input ended because the stream it comes through is closed, which for a
    /// terminal is a hang-up and not the end-of-file key.
    fn hung_up(&self) -> bool {
        false
    }
}

/// What [`Interaction::flush`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushResult {
    /// Nothing written: the chunks stay in the response.
    Kept,
    /// Written.
    Written,
    /// Written up to the moment the interrupt key was pressed; the rest is discarded.
    Interrupted,
}

/// What [`Interaction::read_input`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputLine {
    /// A line, without its terminator.
    Line(Vec<u8>),
    /// End of input (`^D` on an empty line, closed stream, no terminal).
    Eof,
    /// The interrupt key.
    Interrupt,
}

/// An [`Interaction`] that never has input (exec requests).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoInteraction;

impl Interaction for NoInteraction {
    fn ask<'a>(
        &'a mut self,
        _before: Vec<OutputChunk>,
        _prompt: Vec<u8>,
        _echo: bool,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { None })
    }

    fn shows_prompts(&self) -> bool {
        false
    }
}

/// Per-session state shared by the session and its engine.
pub struct SessionCtx {
    pub conn: ConnInfo,
    pub env: Arc<dyn Env>,
    pub hooks: Hooks,
    pub limits: Limits,
    /// Work and memory spent by the current line and the session.
    pub meter: Meter,
    pub emitter: Emitter,
    /// Principal the session runs as.
    pub user: String,
    pub secret: Arc<SecretFn>,
    degraded: AtomicBool,
    synthetic: AtomicBool,
    misses: AtomicU64,
    seq: AtomicU64,
}

impl std::fmt::Debug for SessionCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCtx")
            .field("session_id", &self.conn.session_id)
            .field("user", &self.user)
            .finish()
    }
}

/// An answer to a miss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissAnswer {
    pub bytes: Vec<u8>,
    pub exit_status: i32,
    pub source: ResponseSource,
}

impl SessionCtx {
    /// Context for one session.
    pub fn new(
        conn: ConnInfo,
        env: Arc<dyn Env>,
        hooks: Hooks,
        limits: Limits,
        user: &str,
    ) -> Self {
        let emitter = Emitter::new(
            hooks.observer.clone(),
            env.clone(),
            &conn.decoy_id,
            &conn.session_id,
        );
        let secret = SecretFn::new(hooks.honeytokens.clone(), &conn.decoy_id, &conn.session_id);
        let meter = Meter::new(&limits);
        Self {
            conn,
            env,
            hooks,
            meter,
            limits,
            emitter,
            user: user.to_owned(),
            secret,
            degraded: AtomicBool::new(false),
            synthetic: AtomicBool::new(false),
            misses: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    /// Emits an event.
    pub fn emit(&self, e: ShellEvent) {
        self.emitter.emit(e);
    }

    /// Reports a write with the file as it now is. A content that could not be read back is
    /// reported with an empty hash and an anomaly, never as the hash of nothing.
    pub(crate) fn report_write(&self, path: String, file: Appended, cause: WriteCause) {
        if file.sha256.is_none() {
            self.emit(ShellEvent::Anomaly {
                kind: "file_hash_unavailable".to_owned(),
                detail: path.clone(),
            });
        }
        self.emit(ShellEvent::FileWritten {
            path,
            bytes: file.size,
            sha256: file.sha256.map(hex::encode).unwrap_or_default(),
            cause,
        });
    }

    /// Sequence number of the command line being answered.
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// Starts a new command line and returns its sequence number.
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Whether a degraded answer was given.
    pub fn degraded(&self) -> bool {
        self.degraded.load(Ordering::Relaxed)
    }

    /// Whether a synthetic answer was given.
    pub fn synthetic(&self) -> bool {
        self.synthetic.load(Ordering::Relaxed)
    }

    /// Number of misses.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Marks the session degraded and reports why.
    pub fn mark_degraded(&self, reason: &str) {
        self.degraded.store(true, Ordering::Relaxed);
        self.emit(ShellEvent::Degraded {
            reason: reason.to_owned(),
        });
    }

    /// Reports honeytokens served since the last call.
    pub fn flush_honeytokens(&self) {
        for placement in self.secret.take_served() {
            self.emit(ShellEvent::HoneytokenServed {
                placement,
                seq: self.seq(),
            });
        }
    }

    /// Wall-clock seconds.
    pub fn now_secs(&self) -> i64 {
        i64::try_from(rsh_base::unix_seconds(self.env.as_ref())).unwrap_or(i64::MAX)
    }

    /// Values every render context carries: `now`, `user`, `peer`, `local`, `secret`.
    pub fn base_context(&self) -> BTreeMap<&'static str, Value> {
        let mut m = BTreeMap::new();
        m.insert("now", Value::from(self.now_secs()));
        m.insert("user", Value::from(self.user.clone()));
        m.insert(
            "peer",
            crate::template::to_value(&serde_json::json!({
                "ip": self.conn.peer.ip().to_string(),
                "port": self.conn.peer.port(),
            })),
        );
        m.insert(
            "local",
            crate::template::to_value(&serde_json::json!({
                "ip": self.conn.local.ip().to_string(),
                "port": self.conn.local.port(),
            })),
        );
        m.insert("secret", Value::from_dyn_object(self.secret.clone()));
        m
    }

    /// Sends a miss to the hook and returns the answer to give. Emits `Miss` and, for a
    /// default answer, `Degraded`.
    pub async fn miss(&self, mc: MissContext) -> MissAnswer {
        self.misses.fetch_add(1, Ordering::Relaxed);
        let response = self.hooks.miss.on_miss(&mc).await;
        let answer = match response {
            MissResponse::UseDefault => MissAnswer {
                bytes: mc.default_text.clone().into_bytes(),
                exit_status: 127,
                source: ResponseSource::Degraded,
            },
            MissResponse::Text {
                text,
                exit_status,
                synthetic,
            } => {
                let mut text = text;
                text.truncate(self.limits.max_output_bytes);
                MissAnswer {
                    bytes: text,
                    exit_status,
                    source: if synthetic {
                        ResponseSource::Synthetic
                    } else {
                        ResponseSource::Real
                    },
                }
            }
        };
        self.emit(ShellEvent::Miss {
            seq: self.seq(),
            reason: mc.reason.clone(),
            context: mc.context.clone(),
            raw: mc.line.clone(),
            answered: answer.source,
        });
        match answer.source {
            ResponseSource::Degraded => self.mark_degraded(&format!(
                "miss: {}",
                serde_json::to_string(&mc.reason).unwrap_or_default()
            )),
            ResponseSource::Synthetic => self.synthetic.store(true, Ordering::Relaxed),
            _ => {}
        }
        answer
    }

    /// Builds a [`MissContext`] skeleton.
    #[allow(clippy::too_many_arguments)]
    pub fn miss_context(
        &self,
        engine: crate::event::EngineKind,
        dialect: &str,
        context: &str,
        line: &[u8],
        words: Vec<String>,
        reason: MissReason,
        default_text: String,
    ) -> MissContext {
        MissContext {
            decoy_id: self.conn.decoy_id.clone(),
            session_id: self.conn.session_id.clone(),
            engine,
            dialect: dialect.to_owned(),
            context: context.to_owned(),
            user: self.user.clone(),
            line: RawText::from_bytes(line),
            words,
            stdin: None,
            reason,
            default_text,
        }
    }

    /// Reports a template failure.
    pub fn render_anomaly(&self, detail: &str) {
        self.emit(ShellEvent::Anomaly {
            kind: "render_failed".to_owned(),
            detail: detail.to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_after_a_flush_starts_a_new_chunk() {
        let mut r = Response::default();
        // A delayed command: an empty chunk carrying the delay, written by a flush.
        assert!(r.push(Stream::Stdout, b"", 460, 1024));
        r.flushed = r.chunks.len();
        assert!(r.unflushed().is_empty());
        // What follows on the same stream must stay unwritten until the session writes it.
        assert!(r.push(Stream::Stdout, b"out\n", 0, 1024));
        assert!(r.push(Stream::Stdout, b"more\n", 0, 1024));
        assert_eq!(r.unflushed().len(), 1);
        assert_eq!(r.unflushed()[0].bytes, b"out\nmore\n");
        assert_eq!(r.unflushed()[0].delay_ms, 0);
        assert_eq!(r.stdout(), b"out\nmore\n");
    }
}
