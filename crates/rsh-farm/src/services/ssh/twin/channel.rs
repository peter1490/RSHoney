//! One `shell` or `exec` channel carried to the twin: the bytes both ways, the terminal and
//! its changes, and how the program ended, as the twin says them.

use std::sync::Arc;
use std::time::Duration;

use rsh_proto_ssh::PtyRequest;
use rsh_proto_ssh::backend::{
    ChannelWriter, ExitStatus, SessionKind, SessionRequest, SessionSignal,
};
use rsh_twin::ActivityHandle;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Pty, Sig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use super::client::Link;
use super::evidence::Evidence;
use crate::services::ssh::telemetry::Telemetry;

/// Bytes read from the client at a time.
const CHUNK: usize = 16 * 1024;
/// Most terminal modes passed on; RFC 4254 defines fewer.
const MAX_MODES: usize = 128;

/// The terminal modes of a `pty-req`, as far as they can be read (RFC 4254 §8).
fn modes(encoded: &[u8]) -> Vec<(Pty, u32)> {
    let mut out = Vec::new();
    for entry in encoded.chunks_exact(5).take(MAX_MODES) {
        let [opcode, value @ ..] = entry else {
            break;
        };
        // 0 ends the list; opcodes from 160 on have no defined argument.
        if *opcode == 0 || *opcode >= 160 {
            break;
        }
        let Ok(value) = <[u8; 4]>::try_from(value) else {
            break;
        };
        if let Some(mode) = Pty::from_u8(*opcode) {
            out.push((mode, u32::from_be_bytes(value)));
        }
    }
    out
}

/// The signal of a `signal` request's name.
fn signal(name: &str) -> Sig {
    match name {
        "ABRT" => Sig::ABRT,
        "ALRM" => Sig::ALRM,
        "FPE" => Sig::FPE,
        "HUP" => Sig::HUP,
        "ILL" => Sig::ILL,
        "INT" => Sig::INT,
        "KILL" => Sig::KILL,
        "PIPE" => Sig::PIPE,
        "QUIT" => Sig::QUIT,
        "SEGV" => Sig::SEGV,
        "TERM" => Sig::TERM,
        "USR1" => Sig::USR1,
        other => Sig::Custom(other.to_owned()),
    }
}

/// The name of an `exit-signal`.
fn signal_name(signal: &Sig) -> String {
    match signal {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(name) => name,
    }
    .to_owned()
}

async fn replied(channel: &mut Channel<Msg>, data: &mut Vec<ChannelMsg>) -> bool {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return true,
            Some(ChannelMsg::Failure) | None => return false,
            // What the program says before its request is answered is kept for later.
            Some(message @ (ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. })) => {
                if data.len() < 64 {
                    data.push(message);
                }
            }
            Some(_) => {}
        }
    }
}

/// A channel on the twin, its request made.
pub(super) struct Opened {
    channel: Channel<Msg>,
    early: Vec<ChannelMsg>,
}

/// Opens a channel on the twin and asks of it what the client asked of the decoy. `None`:
/// the twin would not.
pub(super) async fn open(
    link: &Link,
    request: &SessionRequest,
    within: Duration,
) -> Option<Opened> {
    let mut channel = link.session(within).await?;
    let mut early = Vec::new();
    let opening = async {
        if let Some(pty) = &request.pty {
            let PtyRequest {
                term,
                cols,
                rows,
                width_px,
                height_px,
                modes: encoded,
            } = pty;
            channel
                .request_pty(
                    true,
                    term,
                    *cols,
                    *rows,
                    *width_px,
                    *height_px,
                    &modes(encoded),
                )
                .await
                .ok()?;
            // A machine that gives no terminal runs the program without one, as here.
            let _ = replied(&mut channel, &mut early).await;
        }
        for (name, value) in &request.env {
            // Refused ones are the machine's business.
            channel
                .set_env(false, name.clone(), value.clone())
                .await
                .ok()?;
        }
        match &request.kind {
            SessionKind::Shell => channel.request_shell(true).await.ok()?,
            SessionKind::Exec { command } => channel.exec(true, command.clone()).await.ok()?,
            SessionKind::Subsystem { .. } => return None,
        }
        replied(&mut channel, &mut early).await.then_some(())
    };
    tokio::time::timeout(within, opening).await.ok().flatten()?;
    Some(Opened { channel, early })
}

/// What ends a channel besides the twin and the client.
#[derive(Clone, Debug)]
pub(super) struct Stops {
    /// The lease: a kill switch, the pool taking the twin back.
    pub revoked: CancellationToken,
    /// The session: drain, the decoy going away.
    pub cancel: CancellationToken,
    /// What passes either way keeps the twin's session from being idle.
    pub activity: ActivityHandle,
}

/// The channel's record, shared by the two directions.
struct Record {
    evidence: Mutex<Evidence>,
    telemetry: Telemetry,
    activity: ActivityHandle,
}

impl Record {
    async fn with(&self, f: impl FnOnce(&mut Evidence)) {
        // Delivered under the lock, so that the two directions cannot reorder the notes of
        // one command.
        let mut evidence = self.evidence.lock().await;
        f(&mut evidence);
        for note in evidence.take() {
            self.telemetry.deliver(note).await;
        }
    }

    async fn has_open(&self) -> bool {
        self.evidence.lock().await.has_open()
    }
}

/// Reports what is left when the channel is dropped without its end: the client is gone, or
/// the connection is.
struct Last(Arc<Record>);

impl Drop for Last {
    fn drop(&mut self) {
        if let Ok(mut evidence) = self.0.evidence.try_lock() {
            evidence.finish(None);
            for note in evidence.take() {
                self.0.telemetry.send(note);
            }
        }
    }
}

async fn to_twin(
    mut stdin: impl AsyncRead + Unpin,
    writer: &ChannelWriteHalf<Msg>,
    record: &Record,
) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = stdin.read(&mut buf).await.unwrap_or(0);
        let Some(data) = buf.get(..n).filter(|d| !d.is_empty()) else {
            break;
        };
        record.activity.touch();
        record.with(|e| e.input(data)).await;
        if writer.data_bytes(data.to_vec()).await.is_err() {
            // The program takes no more; what it says still comes.
            return;
        }
    }
    let _ = writer.eof().await;
}

async fn signals(
    mut signals: mpsc::Receiver<SessionSignal>,
    writer: &ChannelWriteHalf<Msg>,
    record: &Record,
) {
    while let Some(s) = signals.recv().await {
        match s {
            SessionSignal::WindowChange {
                cols,
                rows,
                width_px,
                height_px,
            } => {
                let size = |v: u32| u16::try_from(v).unwrap_or(u16::MAX);
                record.with(|e| e.resize(size(cols), size(rows))).await;
                let _ = writer.window_change(cols, rows, width_px, height_px).await;
            }
            SessionSignal::Signal { name } => {
                let _ = writer.signal(signal(&name)).await;
            }
            // russh cannot send one.
            SessionSignal::Break { .. } => {}
        }
    }
}

async fn from_twin(
    mut reader: ChannelReadHalf,
    early: Vec<ChannelMsg>,
    mut stdout: ChannelWriter,
    mut stderr: ChannelWriter,
    record: &Record,
    quiet: Duration,
) -> ExitStatus {
    let mut status = ExitStatus::None;
    let mut early = early.into_iter();
    loop {
        let message = match early.next() {
            Some(m) => Some(m),
            None => {
                let waiting = record.has_open().await;
                tokio::select! {
                    m = reader.wait() => m,
                    () = tokio::time::sleep(quiet), if waiting => {
                        record.with(Evidence::quiet).await;
                        continue;
                    }
                }
            }
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                record.activity.touch();
                record.with(|e| e.output(&data)).await;
                // A client that left takes nothing; the program is told by its channel's
                // close, which follows.
                if stdout.write_all(&data).await.is_err() {
                    break;
                }
            }
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                record.activity.touch();
                record.with(|e| e.output(&data)).await;
                if stderr.write_all(&data).await.is_err() {
                    break;
                }
            }
            // The end of the output and the exit reach the client as the twin says them.
            Some(ChannelMsg::Eof) => stdout.eof().await,
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                status = ExitStatus::Code { code: exit_status };
                stdout.exit(status.clone()).await;
            }
            Some(ChannelMsg::ExitSignal {
                signal_name: name,
                core_dumped,
                error_message,
                ..
            }) => {
                status = ExitStatus::Signal {
                    name: signal_name(&name),
                    core_dumped,
                    message: error_message,
                };
                stdout.exit(status.clone()).await;
            }
            Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    status
}

/// The client's side of a session.
pub(super) struct Streams<R> {
    pub stdin: R,
    pub stdout: ChannelWriter,
    pub stderr: ChannelWriter,
    pub signals: mpsc::Receiver<SessionSignal>,
}

/// Carries the client's streams to the opened channel until one side ends it.
pub(super) async fn carry(
    opened: Opened,
    streams: Streams<impl AsyncRead + Unpin + Send>,
    evidence: Evidence,
    telemetry: Telemetry,
    stops: Stops,
    quiet: Duration,
) -> ExitStatus {
    let Streams {
        stdin,
        stdout,
        stderr,
        signals: events,
    } = streams;
    let record = Arc::new(Record {
        evidence: Mutex::new(evidence),
        telemetry,
        activity: stops.activity.clone(),
    });
    let last = Last(record.clone());
    let Opened { channel, early } = opened;
    let (reader, writer) = channel.split();
    let writer = Arc::new(writer);
    let closer = Closer(writer.clone());
    let status = {
        // What the client sends is carried while what the twin sends is, and neither
        // direction waits for the other.
        let inward = async {
            let input = to_twin(stdin, &writer, &record);
            let events = signals(events, &writer, &record);
            tokio::pin!(input, events);
            let mut delivered = false;
            loop {
                tokio::select! {
                    () = &mut events => break,
                    () = &mut input, if !delivered => delivered = true,
                }
            }
            // The engine has let go of the channel: the client closed it, or is gone. What
            // it sent before goes first, then the twin's channel is closed, and what runs
            // there fares as the twin's own SSH server has it.
            if !delivered {
                let _ = tokio::time::timeout(LAST_INPUT, input).await;
            }
            ExitStatus::None
        };
        tokio::select! {
            status = from_twin(reader, early, stdout, stderr, &record, quiet) => status,
            status = inward => status,
            () = stops.revoked.cancelled() => ExitStatus::None,
            () = stops.cancel.cancelled() => ExitStatus::None,
        }
    };
    record.with(|e| e.finish(Some(&status))).await;
    drop(last);
    drop(closer);
    status
}

/// How long what the client had sent may still take to reach the twin once it has left.
const LAST_INPUT: Duration = Duration::from_secs(1);

/// Closes the twin's channel when the farm lets go of it, however that comes about.
struct Closer(Arc<ChannelWriteHalf<Msg>>);

impl Drop for Closer {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let writer = self.0.clone();
            runtime.spawn(async move {
                let _ = writer.close().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_modes_are_read_up_to_their_end() {
        // VINTR 3, ECHO 1, the end, and what follows it.
        let encoded = [1, 0, 0, 0, 3, 53, 0, 0, 0, 1, 0, 0, 0, 0, 0, 53, 0, 0, 0, 0];
        let got = modes(&encoded);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].1, got[1].1), (3, 1));
        assert!(modes(&[53, 0, 0]).is_empty());
        assert!(modes(&[200, 0, 0, 0, 0]).is_empty());
    }

    #[test]
    fn signal_names_go_both_ways() {
        for name in [
            "HUP",
            "INT",
            "KILL",
            "TERM",
            "USR1",
            "USR2",
            "info@openssh.com",
        ] {
            assert_eq!(signal_name(&signal(name)), name);
        }
    }
}
