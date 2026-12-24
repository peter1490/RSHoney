//! Data transfers: listings, downloads and uploads over the data connection, with the control
//! connection watched for `ABOR` while data flows.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use rsh_base::BoxedIo;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::command;
use crate::control::StreamError;
use crate::events::{
    AnomalyKind, DataDirection, DataOutcome, EndReason, FtpEventKind, LineEndingSeen,
};
use crate::framing::{Decoder, Encoder};
use crate::fs::{DirEntry, FileKind, FileMeta, FileWriter, FsError, FtpFileSystem, WriteMode};
use crate::listing::{self, MlsKind};
use crate::path::FtpPath;
use crate::persona::{
    AsciiDownload, AsciiUpload, ForeignPeers, HiddenFiles, ListArgument, OverCap, TransferReplies,
};
use crate::reply::Reply;
use crate::session::{Change, DataSetup, Extra, Flow, Session, XferType, peer_matches, stream_end};
use crate::template::{RenderContext, TransferView};
use crate::upload::{HashingUpload, UploadInfo};

/// What a wildcard listing operand matched.
#[derive(Default)]
struct GlobMatches {
    /// The first directory searched.
    dir: Option<FtpPath>,
    /// Matching entries.
    matches: Vec<GlobMatch>,
}

struct GlobMatch {
    /// Directory part of the name to show, with its final `/` (empty for none).
    prefix: Vec<u8>,
    entry: DirEntry,
    /// The entries of a directory to expand.
    children: Option<Vec<DirEntry>>,
}

/// A listing to send over the data connection.
struct Listed {
    body: Vec<u8>,
    entries: u32,
    dir: Option<FtpPath>,
    /// Sent instead of the completion reply (`listing.missing_after_data`).
    failed: Option<(Reply, FsError)>,
}

impl Listed {
    fn new(body: Vec<u8>, entries: u32, dir: Option<FtpPath>) -> Self {
        Self {
            body,
            entries,
            dir,
            failed: None,
        }
    }
}

/// Why no listing is sent at all: the reply, and what it is about.
type Refused = (Reply, Option<FsError>);

/// Most directory levels `-R` goes down.
const MAX_RECURSION: usize = 32;

/// Watching state of the control connection during one transfer.
#[derive(Default)]
struct Watch {
    /// Still reading the control connection.
    stopped: bool,
    /// The control connection ended during the transfer; the session ends after it.
    end: Option<EndReason>,
    /// Next periodic stall check (`timeouts.data_stall_periodic`).
    next_check: Option<Instant>,
    /// Data moved since the previous periodic check.
    progress: bool,
    /// Bytes moved on the data connection so far (for `STAT` during the transfer).
    moved: u64,
    /// Commands that arrive are run at once (`transfer.during`).
    serve: bool,
    /// What is moving, and its verb.
    kind: Kind,
    verb: String,
    /// The path as shown, and the file's size for a download.
    path: Vec<u8>,
    size: Option<u64>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Listing,
    Download,
    Upload,
}

/// Verbs that never run while a transfer does: they would start a second one, or change how
/// the control connection is protected under it.
const NEVER_DURING: [&str; 13] = [
    "LIST", "NLST", "MLSD", "RETR", "STOR", "STOU", "APPE", "PASV", "PORT", "EPSV", "EPRT", "AUTH",
    "CCC",
];

/// Why the data connection could not be used.
pub(crate) enum OpenFail {
    /// Send this reply; the session goes on.
    Reply(Reply),
    /// Close the control connection without a reply.
    Close(String),
}

fn open_fail(r: Result<Reply, String>) -> OpenFail {
    match r {
        Ok(reply) => OpenFail::Reply(reply),
        Err(error) => OpenFail::Close(error),
    }
}

/// An accepted (or dialled) data connection, before any TLS.
pub(crate) struct Connected {
    io: BoxedIo,
    peer: Option<SocketAddr>,
    direction: DataDirection,
}

/// Result of one watched data operation.
enum Step<T> {
    Done(T),
    Closed(EndReason),
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    Broken(String),
    Stalled,
    SessionLimit,
    Shutdown,
}

/// What a control read during a transfer means.
enum CtlSignal {
    Continue,
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    /// `STAT` without argument, answered during the transfer; `total` bytes to consume.
    Status {
        raw: Vec<u8>,
        ending: LineEndingSeen,
        total: usize,
    },
    /// A buffered line to run now.
    Serve,
    Stop,
    Ended(EndReason),
}

/// A control line that interrupts a transfer.
enum Interrupt {
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    /// A command run during the transfer ended the session.
    Closed(EndReason),
}

impl Interrupt {
    fn step<T>(self) -> Step<T> {
        match self {
            Interrupt::Abort { raw, ending } => Step::Abort { raw, ending },
            Interrupt::Closed(reason) => Step::Closed(reason),
        }
    }
}

/// How a transfer ended (before replies).
enum Ended {
    Complete,
    Closed(EndReason),
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    Broken,
    Stalled,
    OverCap(Reply),
    SessionLimit,
    Shutdown,
}

impl Session {
    // -----------------------------------------------------------------------------------------
    // Shared plumbing
    // -----------------------------------------------------------------------------------------

    /// The reply refusing a transfer before anything happens: no `PORT`/`PASV`, or `PROT P`
    /// required.
    fn transfer_precheck(&self) -> Option<Reply> {
        let p = &self.persona;
        if matches!(self.data, DataSetup::None) {
            return Some(p.transfer.no_data_connection.clone());
        }
        if let Some(t) = &p.tls
            && t.require_private_data
            && !self.prot_private
        {
            return Some(t.data_requires_private.clone());
        }
        None
    }

    fn control_signal(&mut self, r: Result<(), StreamError>, w: &Watch) -> CtlSignal {
        match r {
            Ok(()) => {}
            Err(StreamError::InputLimit) => return CtlSignal::Stop,
            Err(StreamError::Eof { .. }) => return CtlSignal::Ended(EndReason::ClientClosed),
            Err(e) => return CtlSignal::Ended(stream_end(e)),
        }
        let p = Arc::clone(&self.persona);
        let Some((content, total)) = self.ctl.peek_line(p.limits.line_max, p.wire.line_ending)
        else {
            if self.ctl.buffered() > p.limits.line_max {
                return CtlSignal::Stop;
            }
            return CtlSignal::Continue;
        };
        let telnet = command::strip_telnet(&content, p.wire.telnet);
        let parsed = command::split(&telnet.cleaned, &p.wire);
        let verb = parsed.verb.map(|v| p.aliases.get(&v).cloned().unwrap_or(v));
        if verb.as_deref() == Some("ABOR") && p.commands.abor.is_some() && p.transfer.watch_abor {
            let ending = if total.saturating_sub(content.len()) >= 2 {
                LineEndingSeen::Crlf
            } else {
                LineEndingSeen::Lf
            };
            self.ctl.consume(total);
            return CtlSignal::Abort {
                raw: content,
                ending,
            };
        }
        if verb.as_deref() == Some("STAT")
            && parsed.arg.is_none()
            && self.status_reply(w.kind).is_some()
        {
            let ending = if total.saturating_sub(content.len()) >= 2 {
                LineEndingSeen::Crlf
            } else {
                LineEndingSeen::Lf
            };
            return CtlSignal::Status {
                raw: content,
                ending,
                total,
            };
        }
        if w.serve && total <= p.limits.line_max.saturating_add(2) {
            return CtlSignal::Serve;
        }
        // Any other command waits until the transfer ends.
        CtlSignal::Stop
    }

    /// The reply to a `STAT` sent during a transfer of this kind.
    fn status_reply(&self, kind: Kind) -> Option<&Reply> {
        let s = self.persona.commands.stat.as_ref()?;
        match (&s.during_upload, kind) {
            (Some(r), Kind::Upload) => Some(r),
            _ => s.during_transfer.as_ref(),
        }
    }

    /// Answers a `STAT` received during a transfer, and records it as a command.
    async fn status_during_transfer(
        &mut self,
        raw: Vec<u8>,
        ending: LineEndingSeen,
        total: usize,
        w: &mut Watch,
    ) {
        self.ctl.consume(total);
        let p = Arc::clone(&self.persona);
        let Some(r) = self.status_reply(w.kind).cloned() else {
            return;
        };
        let words = p.commands.stat.as_ref().and_then(|s| s.words.as_ref());
        let peer = self.data_peer;
        let word = words.map_or("", |words| match peer {
            Some((_, DataDirection::Active)) => words.active_transfer.as_str(),
            _ => words.passive_transfer.as_str(),
        });
        let outer = std::mem::take(&mut self.replies_this_cmd);
        let x = Extra {
            bytes: Some(w.moved),
            session_bytes: Some(self.data_bytes.saturating_add(w.moved)),
            path: Some(&w.path),
            size: w.size,
            command: Some("STAT"),
            transfer: Some(TransferView {
                command: &w.verb,
                word,
                peer: peer.and_then(|(a, _)| a),
            }),
            ..Extra::default()
        };
        let flow = self.reply(&r, &x).await;
        let codes = std::mem::replace(&mut self.replies_this_cmd, outer);
        self.defer(FtpEventKind::Command {
            verb: "STAT".into(),
            raw,
            redacted: false,
            line_ending: ending,
            replies: codes,
            served: true,
        });
        self.commands = self.commands.saturating_add(1);
        if let Flow::Close(reason) = flow {
            w.stopped = true;
            w.end = Some(reason);
        }
    }

    /// Examines the control lines already buffered: answers `STAT`, runs what may run during
    /// the transfer, and returns what interrupts it.
    async fn buffered_signal(&mut self, w: &mut Watch) -> Option<Interrupt> {
        while !w.stopped && self.ctl.buffered() > 0 {
            match self.control_signal(Ok(()), w) {
                CtlSignal::Status { raw, ending, total } => {
                    self.status_during_transfer(raw, ending, total, w).await;
                }
                CtlSignal::Serve => {
                    if let Some(reason) = self.serve_during_transfer(w).await {
                        return Some(Interrupt::Closed(reason));
                    }
                }
                CtlSignal::Continue => return None,
                other => {
                    return self
                        .apply_signal(other, w)
                        .map(|(raw, ending)| Interrupt::Abort { raw, ending });
                }
            }
        }
        None
    }

    /// For a server that runs commands during a transfer: takes what the control connection
    /// has, without waiting for it, and answers it. Such a server looks only as data moves, so
    /// this is called between writes and after each chunk received.
    async fn look_for_commands(&mut self, w: &mut Watch) -> Option<Interrupt> {
        if !w.serve || w.stopped {
            return None;
        }
        let read = tokio::select! {
            biased;
            r = self.ctl.read_once() => Some(r),
            () = std::future::ready(()) => None,
        };
        if let Some(r) = read {
            let s = self.control_signal(r, w);
            if let Some((raw, ending)) = self.apply_signal(s, w) {
                return Some(Interrupt::Abort { raw, ending });
            }
        }
        self.buffered_signal(w).await
    }

    /// Takes one buffered line and answers it as `transfer.during` says. Returns why the
    /// session ends, when it does.
    async fn serve_during_transfer(&mut self, w: &mut Watch) -> Option<EndReason> {
        let p = Arc::clone(&self.persona);
        let taken = p.transfer.during.as_ref().zip(
            self.ctl
                .take_buffered_line(p.limits.line_max, p.wire.line_ending),
        );
        let Some((during, line)) = taken else {
            // A line that is not taken (too long) waits for the end of the transfer.
            w.stopped = true;
            return None;
        };
        let cleaned = command::strip_telnet(&line.content, p.wire.telnet).cleaned;
        let parsed = command::split(&cleaned, &p.wire);
        let verb = parsed.verb.map(|v| p.aliases.get(&v).cloned().unwrap_or(v));
        let fixed = verb.as_deref().and_then(|v| {
            let r = during.replies.get(v).or_else(|| {
                (during.refuse.iter().any(|x| x == v) || NEVER_DURING.contains(&v))
                    .then_some(&during.refused)
            })?;
            // A password goes the usual way, which keeps it out of the record.
            (v != "PASS").then_some((v, r))
        });
        let flow = if let Some((v, r)) = fixed {
            let outer = std::mem::take(&mut self.replies_this_cmd);
            let x = Extra {
                arg: parsed.arg.as_deref(),
                command: Some(v),
                ..Extra::default()
            };
            let flow = self.reply(r, &x).await;
            let codes = std::mem::replace(&mut self.replies_this_cmd, outer);
            self.defer(FtpEventKind::Command {
                verb: v.to_owned(),
                raw: line.content,
                redacted: false,
                line_ending: line.ending,
                replies: codes,
                served: true,
            });
            self.commands = self.commands.saturating_add(1);
            flow
        } else {
            self.serve_nested(line).await
        };
        match flow {
            Flow::Continue => self.ctl.flush().await.err().map(stream_end),
            Flow::Close(reason) => Some(reason),
        }
    }

    /// Applies a control signal; returns an abort request.
    fn apply_signal(&mut self, s: CtlSignal, w: &mut Watch) -> Option<(Vec<u8>, LineEndingSeen)> {
        match s {
            // Answered by the watched data operation, which can write.
            CtlSignal::Continue | CtlSignal::Status { .. } | CtlSignal::Serve => None,
            CtlSignal::Stop => {
                w.stopped = true;
                None
            }
            CtlSignal::Ended(reason) => {
                w.stopped = true;
                w.end = Some(reason);
                None
            }
            CtlSignal::Abort { raw, ending } => Some((raw, ending)),
        }
    }

    /// Starts watching the control connection: a line already buffered (pipelined behind the
    /// transfer command) is examined first. Returns an abort request when it is `ABOR`.
    fn start_watch(&mut self, kind: Kind, verb: &str, path: &[u8]) -> (Watch, Option<Ended>) {
        let mut w = Watch {
            kind,
            verb: verb.to_owned(),
            path: path.to_vec(),
            ..Watch::default()
        };
        if self.persona.timeouts.data_stall_periodic {
            let period = Duration::from_secs(self.persona.timeouts.data_stall_secs);
            w.next_check = Some(Instant::now() + period);
        }
        let watched = match &self.persona.transfer.during {
            Some(d) => {
                let sent_by_kernel = d.not_plain_binary_downloads
                    && !self.prot_private
                    && self.xtype == XferType::Image;
                w.serve = match kind {
                    Kind::Listing => false,
                    Kind::Download => !sent_by_kernel,
                    Kind::Upload => true,
                };
                w.serve
            }
            None => self.persona.transfer.watch_abor || self.status_reply(kind).is_some(),
        };
        if !watched {
            // Commands wait in the buffer until the transfer ends.
            w.stopped = true;
            return (w, None);
        }
        if w.serve {
            return (w, None);
        }
        let s = self.control_signal(Ok(()), &w);
        let abort = self
            .apply_signal(s, &mut w)
            .map(|(raw, ending)| Ended::Abort { raw, ending });
        (w, abort)
    }

    /// When the stall timer fires next: the periodic check, or `data_stall_secs` from now.
    fn stall_deadline(&self, w: &Watch) -> Instant {
        let stall = Duration::from_secs(self.persona.timeouts.data_stall_secs);
        w.next_check.unwrap_or_else(|| Instant::now() + stall)
    }

    /// The stall timer fired: `true` when the transfer stalled. A periodic check that saw
    /// progress re-arms itself.
    fn stall_fired(&self, w: &mut Watch) -> bool {
        let Some(at) = w.next_check else {
            return true;
        };
        if !w.progress {
            return true;
        }
        w.progress = false;
        w.next_check = Some(at + Duration::from_secs(self.persona.timeouts.data_stall_secs));
        false
    }

    /// Writes `chunk` to the data connection while watching the control connection.
    async fn write_watched(&mut self, data: &mut BoxedIo, chunk: &[u8], w: &mut Watch) -> Step<()> {
        let handler = Arc::clone(&self.handler);
        let mut shutdown = handler.shutdown_signal();
        let mut off = 0usize;
        let sleep = tokio::time::sleep_until(self.stall_deadline(w));
        tokio::pin!(sleep);
        let session_end = self.deadline;
        loop {
            tokio::task::coop::consume_budget().await;
            if Instant::now() >= session_end {
                return Step::SessionLimit;
            }
            let interrupt = if w.serve {
                self.look_for_commands(w).await
            } else {
                self.buffered_signal(w).await
            };
            if let Some(i) = interrupt {
                return i.step();
            }
            let Some(rest) = chunk.get(off..).filter(|r| !r.is_empty()) else {
                return Step::Done(());
            };
            tokio::select! {
                biased;
                () = &mut shutdown => return Step::Shutdown,
                r = data.write(rest) => {
                    match r {
                        Ok(0) => return Step::Broken("write returned zero".into()),
                        Ok(n) => {
                            off = off.saturating_add(n);
                            w.moved = w.moved.saturating_add(n as u64);
                            w.progress = true;
                            if w.next_check.is_none() {
                                sleep.as_mut().reset(self.stall_deadline(w));
                            }
                        }
                        Err(e) => return Step::Broken(e.to_string()),
                    }
                }
                r = self.ctl.read_once(), if !w.stopped && !w.serve => {
                    let s = self.control_signal(r, w);
                    if let Some((raw, ending)) = self.apply_signal(s, w) {
                        return Step::Abort { raw, ending };
                    }
                }
                () = tokio::time::sleep_until(session_end) => return Step::SessionLimit,
                () = &mut sleep => {
                    if self.stall_fired(w) {
                        return Step::Stalled;
                    }
                    sleep.as_mut().reset(self.stall_deadline(w));
                }
            }
        }
    }

    /// Reads from the data connection while watching the control connection.
    async fn read_watched(
        &mut self,
        data: &mut BoxedIo,
        buf: &mut [u8],
        w: &mut Watch,
    ) -> Step<usize> {
        let handler = Arc::clone(&self.handler);
        let mut shutdown = handler.shutdown_signal();
        let sleep = tokio::time::sleep_until(self.stall_deadline(w));
        tokio::pin!(sleep);
        let session_end = self.deadline;
        loop {
            tokio::task::coop::consume_budget().await;
            if Instant::now() >= session_end {
                return Step::SessionLimit;
            }
            if !w.serve
                && let Some(i) = self.buffered_signal(w).await
            {
                return i.step();
            }
            // A data read is cancel-safe, so it is rebuilt each round.
            tokio::select! {
                biased;
                () = &mut shutdown => return Step::Shutdown,
                r = data.read(buf) => {
                    return match r {
                        Ok(n) => {
                            w.progress = true;
                            w.moved = w.moved.saturating_add(n as u64);
                            Step::Done(n)
                        }
                        Err(e) => Step::Broken(e.to_string()),
                    };
                }
                r = self.ctl.read_once(), if !w.stopped && !w.serve => {
                    let s = self.control_signal(r, w);
                    if let Some((raw, ending)) = self.apply_signal(s, w) {
                        return Step::Abort { raw, ending };
                    }
                }
                () = tokio::time::sleep_until(session_end) => return Step::SessionLimit,
                () = &mut sleep => {
                    if self.stall_fired(w) {
                        return Step::Stalled;
                    }
                    sleep.as_mut().reset(self.stall_deadline(w));
                }
            }
        }
    }

    /// Establishes the data connection prepared by `PASV`/`EPSV`/`PORT`/`EPRT`, with the peer
    /// check (no TLS yet). On failure returns the reply to send.
    async fn connect_data(&mut self, setup: DataSetup) -> Result<Connected, OpenFail> {
        self.connect_data_inner(setup).await.map_err(open_fail)
    }

    /// Protects a connected data connection when `PROT P` is in force.
    async fn secure_data(&mut self, c: Connected) -> Result<BoxedIo, OpenFail> {
        self.secure_data_inner(c).await.map_err(open_fail)
    }

    /// Waits for `wait` while reading what the client sends meanwhile (it is served after the
    /// data connection), and reports at once a client that closed the control connection.
    /// The wait goes on either way: vsftpd serves a data connection made after its client has
    /// left.
    async fn watching_control<T>(&mut self, wait: impl Future<Output = T>) -> T {
        tokio::pin!(wait);
        let held = self.persona.limits.line_max;
        loop {
            if self.ctl.buffered() > held {
                return wait.await;
            }
            tokio::select! {
                biased;
                done = &mut wait => return done,
                read = self.ctl.read_once() => match read {
                    Ok(()) => {}
                    Err(StreamError::Eof { .. }) => {
                        self.anomaly(
                            AnomalyKind::LeftAwaitingData,
                            "control connection closed while a data connection was awaited",
                            None,
                        );
                        return wait.await;
                    }
                    Err(_) => return wait.await,
                },
            }
        }
    }

    /// `Err(Ok(reply))` to reply, `Err(Err(error))` to close silently.
    async fn connect_data_inner(
        &mut self,
        setup: DataSetup,
    ) -> Result<Connected, Result<Reply, String>> {
        let p = Arc::clone(&self.persona);
        let connect = Duration::from_secs(p.timeouts.data_connect_secs);
        let handler = Arc::clone(&self.handler);
        let (io, peer, direction) = match setup {
            DataSetup::None => return Err(Ok(p.transfer.no_data_connection.clone())),
            // Nothing is there any more: bytes sent are lost and none arrive.
            DataSetup::Spent { .. } => {
                return Ok(Connected {
                    io: Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())),
                    peer: None,
                    direction: DataDirection::Passive,
                });
            }
            DataSetup::Passive { mut listener } => {
                let deadline = Instant::now() + connect;
                let mut foreign = 0u32;
                loop {
                    let accepted = tokio::time::timeout_at(deadline, listener.accept());
                    match self.watching_control(accepted).await {
                        Err(_) => {
                            self.data_event(
                                DataDirection::Passive,
                                None,
                                DataOutcome::Timeout,
                                false,
                            );
                            self.data_timed_out = p.transfer.connect_timeout_closes;
                            return Err(Ok(p.transfer.cant_open.clone()));
                        }
                        Ok(Err(_)) => {
                            self.data_event(
                                DataDirection::Passive,
                                None,
                                DataOutcome::Failed,
                                false,
                            );
                            return Err(Ok(p.transfer.cant_open.clone()));
                        }
                        Ok(Ok((io, peer))) => {
                            if p.passive.check_peer && !peer_matches(peer.ip(), self.conn.peer.ip())
                            {
                                self.data_event(
                                    DataDirection::Passive,
                                    Some(peer),
                                    DataOutcome::BadPeer,
                                    false,
                                );
                                self.anomaly(
                                    AnomalyKind::DataPeerMismatch,
                                    &format!(
                                        "data connection from {peer}, control from {}",
                                        self.conn.peer
                                    ),
                                    None,
                                );
                                if let ForeignPeers::Skip { max } = p.passive.foreign_peers
                                    && foreign < max
                                {
                                    foreign = foreign.saturating_add(1);
                                    drop(io);
                                    continue;
                                }
                                return Err(Ok(p.passive.bad_peer.clone()));
                            }
                            break (io, Some(peer), DataDirection::Passive);
                        }
                    }
                }
            }
            DataSetup::Active { target } => {
                let conn = self.conn.clone();
                let connected = tokio::time::timeout(
                    connect,
                    handler.data_channels().connect_active(&conn, target),
                );
                let res = self.watching_control(connected).await;
                match res {
                    Ok(Ok(io)) => (io, Some(target), DataDirection::Active),
                    Ok(Err(crate::data::DataError::Refused)) => {
                        self.data_event(
                            DataDirection::Active,
                            Some(target),
                            DataOutcome::Refused,
                            false,
                        );
                        return Err(Ok(p.transfer.cant_open.clone()));
                    }
                    Ok(Err(_)) => {
                        self.data_event(
                            DataDirection::Active,
                            Some(target),
                            DataOutcome::Failed,
                            false,
                        );
                        return Err(Ok(p.transfer.cant_open.clone()));
                    }
                    Err(_) => {
                        self.data_event(
                            DataDirection::Active,
                            Some(target),
                            DataOutcome::Timeout,
                            false,
                        );
                        return Err(Ok(p.transfer.cant_open.clone()));
                    }
                }
            }
        };
        Ok(Connected {
            io,
            peer,
            direction,
        })
    }

    async fn secure_data_inner(&mut self, c: Connected) -> Result<BoxedIo, Result<Reply, String>> {
        let Connected {
            io,
            peer,
            direction,
        } = c;
        let p = Arc::clone(&self.persona);
        let handler = Arc::clone(&self.handler);
        // Every connection made has a peer: without one there is nothing to protect.
        if peer.is_none() {
            return Ok(io);
        }
        if !self.prot_private {
            self.data_event(direction, peer, DataOutcome::Established, false);
            return Ok(io);
        }
        let tls_failed: Result<Reply, String> = match &p.tls {
            Some(t) if t.data_tls_failed_close => {
                Err("data-connection TLS handshake failed".into())
            }
            Some(t) => Ok(t.data_tls_failed.clone()),
            None => Ok(p.transfer.cant_open.clone()),
        };
        let hs = Duration::from_secs(p.timeouts.tls_handshake_secs);
        let done = if let Some(up) = handler.data_tls_upgrader() {
            match tokio::time::timeout(hs, up.upgrade_data(io, &self.conn)).await {
                Ok(Ok(u)) => Some((u.io, u.resumed)),
                _ => None,
            }
        } else if let Some(up) = handler.tls_upgrader() {
            match tokio::time::timeout(hs, up.upgrade(io, &self.conn)).await {
                Ok(Ok((io, _))) => Some((io, None)),
                _ => None,
            }
        } else {
            self.data_event(direction, peer, DataOutcome::Failed, false);
            return Err(tls_failed);
        };
        let Some((mut io, resumed)) = done else {
            self.data_event(direction, peer, DataOutcome::Failed, true);
            return Err(tls_failed);
        };
        if resumed == Some(false)
            && let Some(r) = p.tls.as_ref().and_then(|t| t.data_not_resumed.clone())
        {
            self.data_event(direction, peer, DataOutcome::Failed, true);
            let wt = Duration::from_secs(p.limits.write_timeout_secs);
            let _ = tokio::time::timeout(wt, io.shutdown()).await;
            return Err(Ok(r));
        }
        self.data_event(direction, peer, DataOutcome::Established, true);
        Ok(io)
    }

    fn data_event(
        &mut self,
        direction: DataDirection,
        peer: Option<SocketAddr>,
        outcome: DataOutcome,
        tls: bool,
    ) {
        self.emit(FtpEventKind::DataConnection {
            direction,
            peer,
            outcome,
            tls,
        });
    }

    /// Sends the preliminary reply and opens the data connection, in the persona's order.
    /// `Err` carries the flow after the failure reply.
    async fn begin_transfer(
        &mut self,
        replies: &TransferReplies,
        x: &Extra<'_>,
    ) -> Result<BoxedIo, Flow> {
        let setup = std::mem::replace(&mut self.data, DataSetup::None);
        let remaining = x
            .size
            .map(|s| s.saturating_sub(x.offset.unwrap_or_default()));
        let counted = match remaining {
            Some(1) => replies.one_byte.as_ref(),
            Some(0) => replies.no_bytes.as_ref(),
            _ => None,
        };
        let opening = match (self.xtype, counted) {
            (XferType::Ascii, Some(c)) => &c.opening_ascii,
            (XferType::Image, Some(c)) => &c.opening_binary,
            (XferType::Ascii, None) => &replies.opening_ascii,
            (XferType::Image, None) => &replies.opening_binary,
        };
        let before = self.persona.transfer.mark_before_connect;
        if before && let Flow::Close(r) = self.reply(opening, x).await {
            return Err(Flow::Close(r));
        }
        let connected = match self.connect_data(setup).await {
            Ok(c) => c,
            Err(f) if !self.data_timed_out => return Err(self.open_failed(f, x).await),
            Err(_) => return Err(Flow::Close(EndReason::IdleTimeout)),
        };
        let late = self.prot_private
            && self
                .persona
                .tls
                .as_ref()
                .is_some_and(|t| t.data_handshake_after_mark);
        let opening = replies.already_open.as_ref().unwrap_or(opening);
        self.data_peer = Some((connected.peer, connected.direction));
        let io = if late {
            if !before && let Flow::Close(r) = self.reply(opening, x).await {
                return Err(Flow::Close(r));
            }
            if let Err(e) = self.ctl.flush().await {
                return Err(Flow::Close(stream_end(e)));
            }
            match self.secure_data(connected).await {
                Ok(io) => io,
                Err(f) => return Err(self.open_failed(f, x).await),
            }
        } else {
            let io = match self.secure_data(connected).await {
                Ok(io) => io,
                Err(f) => return Err(self.open_failed(f, x).await),
            };
            if !before && let Flow::Close(r) = self.reply(opening, x).await {
                return Err(Flow::Close(r));
            }
            io
        };
        if let Err(e) = self.ctl.flush().await {
            return Err(Flow::Close(stream_end(e)));
        }
        Ok(io)
    }

    /// Sends the reply for a data connection that could not be opened, or closes.
    async fn open_failed(&mut self, f: OpenFail, x: &Extra<'_>) -> Flow {
        match f {
            OpenFail::Reply(r) => self.reply(&r, x).await,
            OpenFail::Close(error) => Flow::Close(EndReason::TlsFailed { error }),
        }
    }

    /// Closes the data connection and sends the replies for how the transfer ended.
    async fn finish_transfer(
        &mut self,
        mut data: BoxedIo,
        ended: Ended,
        replies: &TransferReplies,
        x: &Extra<'_>,
        w: Watch,
        upload: bool,
    ) -> Flow {
        let p = Arc::clone(&self.persona);
        self.last_transfer = Instant::now();
        self.data_bytes = self.data_bytes.saturating_add(w.moved);
        let flow = match ended {
            Ended::Complete => {
                let wt = Duration::from_secs(p.limits.write_timeout_secs);
                let _ = tokio::time::timeout(wt, async {
                    let _ = data.flush().await;
                    data.shutdown().await
                })
                .await;
                if !upload && p.transfer.linger_secs > 0 {
                    let mut sink = [0u8; 1024];
                    let linger = Duration::from_secs(p.transfer.linger_secs);
                    let _ = tokio::time::timeout(linger, async {
                        while data.read(&mut sink).await.is_ok_and(|n| n > 0) {}
                    })
                    .await;
                }
                drop(data);
                self.reply(&replies.complete, x).await
            }
            Ended::Closed(reason) => {
                drop(data);
                return Flow::Close(reason);
            }
            Ended::Abort { raw, ending } => {
                drop(data);
                match p.commands.abor.clone() {
                    Some(a) => {
                        let pair = p
                            .transfer
                            .during
                            .as_ref()
                            .and_then(|d| d.abort_protected.as_ref())
                            .filter(|_| !upload && self.prot_private);
                        let (aborted, success) = match pair {
                            // The `ABOR` handler answers before the transfer notices.
                            Some(pair) => (&pair.then, &pair.first),
                            None => (&a.aborted, &a.success),
                        };
                        if pair.is_none()
                            && let Flow::Close(r) = self.reply(aborted, x).await
                        {
                            return Flow::Close(r);
                        }
                        let outer = std::mem::take(&mut self.replies_this_cmd);
                        let mut flow = self.reply(success, &Extra::default()).await;
                        let codes = std::mem::replace(&mut self.replies_this_cmd, outer);
                        if pair.is_some() && matches!(flow, Flow::Continue) {
                            flow = self.reply(aborted, x).await;
                        }
                        self.deferred.push(FtpEventKind::Command {
                            verb: "ABOR".into(),
                            raw,
                            redacted: false,
                            line_ending: ending,
                            replies: codes,
                            served: true,
                        });
                        self.commands = self.commands.saturating_add(1);
                        flow
                    }
                    None => self.reply(&p.transfer.aborted, x).await,
                }
            }
            Ended::Broken => {
                drop(data);
                let r = match &p.transfer.upload_aborted {
                    Some(r) if upload => r,
                    _ => &p.transfer.aborted,
                };
                self.reply(r, x).await
            }
            Ended::Stalled => {
                drop(data);
                let r = p
                    .transfer
                    .stall_reply
                    .as_ref()
                    .unwrap_or(&p.transfer.aborted);
                self.reply(r, x).await
            }
            Ended::OverCap(r) => {
                drop(data);
                self.reply(&r, x).await
            }
            Ended::SessionLimit => {
                drop(data);
                return self
                    .reply_then_close(p.replies.session_limit.as_ref(), EndReason::SessionLimit)
                    .await;
            }
            Ended::Shutdown => {
                drop(data);
                let r = p.replies.shutdown.clone();
                if let Some(r) = r {
                    let _ = self.reply(&r, x).await;
                }
                return Flow::Close(EndReason::Shutdown);
            }
        };
        // When the client closed the control connection during the transfer, that is why the
        // session ends, whatever happened to the final reply.
        match w.end {
            Some(end) => Flow::Close(end),
            None => flow,
        }
    }

    /// Streams an in-memory body (a listing).
    async fn send_body(&mut self, data: &mut BoxedIo, body: &[u8], w: &mut Watch) -> Ended {
        let chunk = self.persona.limits.data_chunk_bytes;
        let mut encoder = self.encoder();
        for part in body.chunks(chunk.max(1)) {
            match self.send_piece(data, part, encoder.as_mut(), w).await {
                Step::Done(()) => {}
                other => return step_end(other),
            }
        }
        self.send_end(data, encoder, w).await
    }

    /// The encoder of the representation in force, when it is not the plain stream.
    fn encoder(&self) -> Option<Encoder> {
        let form = self.form();
        (!form.is_plain()).then(|| Encoder::new(form))
    }

    async fn send_piece(
        &mut self,
        data: &mut BoxedIo,
        piece: &[u8],
        encoder: Option<&mut Encoder>,
        w: &mut Watch,
    ) -> Step<()> {
        match encoder {
            Some(e) => {
                let wire = e.push(piece);
                self.write_watched(data, &wire, w).await
            }
            None => self.write_watched(data, piece, w).await,
        }
    }

    /// Writes what marks the end of the file, after the last piece.
    async fn send_end(
        &mut self,
        data: &mut BoxedIo,
        encoder: Option<Encoder>,
        w: &mut Watch,
    ) -> Ended {
        let Some(mut e) = encoder else {
            return Ended::Complete;
        };
        match self.write_watched(data, &e.finish(), w).await {
            Step::Done(()) => Ended::Complete,
            other => step_end(other),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Listings
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn cmd_list(&mut self, verb: &str, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let x = Extra {
            arg,
            ..Extra::default()
        };
        if verb == "MLSD" && p.mlst.is_none() {
            return Flow::Continue;
        }
        if let Some(r) = self.transfer_precheck() {
            return self.reply(&r, &x).await;
        }
        // `{operand}`: the path without the options.
        let operand = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        )
        .path;
        // `LIST` names the expanded path, `NLST` the one given.
        let operand = match operand {
            Some(o) if verb == "LIST" => Some(self.expand_home(&o).into_owned()),
            o => o,
        };
        let x = Extra {
            operand: operand.as_deref(),
            ..x
        };
        let mut unreadable = false;
        let built: Result<Listed, Refused> = match verb {
            "MLSD" => self.mlsd_body(arg).await,
            _ if p.listing.argument == ListArgument::DirectoryOrFilter => {
                let l = self.filtered_listing(arg, verb == "LIST", false).await;
                unreadable = !l.opened;
                let eol = p.listing.line_ending.bytes();
                let mut body = Vec::new();
                for line in &l.lines {
                    body.extend_from_slice(line);
                    body.extend_from_slice(eol);
                }
                let n = u32::try_from(l.lines.len()).unwrap_or(u32::MAX);
                Ok(Listed::new(body, n, l.dir))
            }
            "NLST" => self.nlst_body(arg).await,
            _ => self.list_body(arg).await,
        };
        let Listed {
            body,
            entries,
            dir: target,
            failed,
        } = match built {
            Ok(b) => b,
            Err((r, why)) => {
                return match why {
                    Some(e) => self.refused(&r, &x, &e).await,
                    None => self.reply(&r, &x).await,
                };
            }
        };
        let mut replies = match verb {
            "MLSD" => p.mlst.as_ref().map(|m| m.mlsd.clone()),
            "NLST" => p.transfer.nlst.clone(),
            _ => None,
        }
        .unwrap_or_else(|| p.transfer.list.clone());
        if unreadable && let Some(r) = &p.listing.unreadable {
            replies.complete = r.clone();
        }
        let why = failed.map(|(r, e)| {
            replies.complete = r;
            self.reason(&e)
        });
        let shown = target.as_ref().map(|t| self.display(t)).unwrap_or_default();
        let x = Extra {
            path: Some(&shown),
            operand: operand.as_deref(),
            bytes: Some(body.len() as u64),
            reason: why.as_deref(),
            ..x
        };
        let mut data = match self.begin_transfer(&replies, &x).await {
            Ok(d) => d,
            Err(flow) => return flow,
        };
        let (mut w, pre) = self.start_watch(Kind::Listing, verb, &shown);
        let ended = match pre {
            Some(abort) => abort,
            None => self.send_body(&mut data, &body, &mut w).await,
        };
        self.listings = self.listings.saturating_add(1);
        self.emit(FtpEventKind::Listing {
            verb: verb.to_owned(),
            path: target.map(|t| t.display_lossy()).unwrap_or_default(),
            entries,
            bytes: body.len() as u64,
        });
        self.finish_transfer(data, ended, &replies, &x, w, false)
            .await
    }

    /// Resolves a listing argument; `None` path when it cannot exist.
    fn resolve_listing(&mut self, given: Option<&[u8]>) -> Option<FtpPath> {
        match given {
            Some(a) => self.resolve_path(a),
            None => Some(self.cwd.clone()),
        }
    }

    /// The entries a wildcard operand (`listing.glob`) matches: `None` when `given` is not
    /// one. `nlst` picks the reply when nothing matches.
    async fn glob_entries(
        &mut self,
        given: &[u8],
        all: bool,
        nlst: bool,
    ) -> Option<Result<GlobMatches, Refused>> {
        let p = Arc::clone(&self.persona);
        let g = p.listing.glob.as_ref()?;
        if p.listing.argument != ListArgument::Path {
            return None;
        }
        let wild = |s: &[u8]| {
            let unescaped;
            let s = if g.backslash_escapes {
                unescaped = without_escaped(s);
                &unescaped
            } else {
                s
            };
            s.iter()
                .any(|&b| b == b'*' || b == b'?' || (g.braces && b == b'{'))
                || (g.brackets && has_class(s))
        };
        let cut = given.iter().rposition(|&b| b == b'/');
        let (prefix, pat) = match cut {
            Some(i) => (given.get(..=i)?, given.get(i.saturating_add(1)..)?),
            None => (&given[..0], given),
        };
        if pat.is_empty()
            || !(wild(pat) || (g.directories && wild(prefix)))
            || (!g.directories && wild(prefix))
        {
            return None;
        }
        // The reply when nothing matches; absent: an empty listing.
        let no_match = || -> Option<Refused> {
            let own = if nlst { &g.nlst_no_match } else { &None };
            let shared = g.no_match.clone();
            let fallback = if !nlst && p.listing.missing_after_data.is_some() {
                None
            } else {
                p.listing.missing.clone()
            };
            own.clone().or(shared).or(fallback).map(|r| (r, None))
        };
        let nothing = || Some(no_match().map_or_else(|| Ok(GlobMatches::default()), Err));
        let Some(fs) = self.fs() else {
            return nothing();
        };
        let max = p.limits.max_listing_entries;
        // The directories to search, as shown and as found.
        let mut places: Vec<(Vec<u8>, FtpPath)> = Vec::new();
        if wild(prefix) {
            let absolute = prefix.first() == Some(&b'/');
            let start = if absolute {
                self.resolve_listing(Some(b"/"))
            } else {
                Some(self.cwd.clone())
            };
            let Some(start) = start else {
                return nothing();
            };
            places.push((if absolute { b"/".to_vec() } else { Vec::new() }, start));
            let mut examined = 0usize;
            for part in prefix.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
                let mut next = Vec::new();
                for (shown, dir) in &places {
                    if wild(part) {
                        let entries = self.readable_entries(fs.as_ref(), dir).await;
                        for e in listing::prepare(&p.listing, entries, false) {
                            examined = examined.saturating_add(1);
                            if examined > max {
                                break;
                            }
                            if e.meta.is_dir()
                                && crate::dirlist::glob_match_opts(
                                    part, &e.name, g.braces, g.brackets,
                                )
                            {
                                let mut name = shown.clone();
                                name.extend_from_slice(&e.name);
                                name.push(b'/');
                                next.push((name, dir.join(&e.name)));
                            }
                        }
                    } else {
                        let mut name = shown.clone();
                        name.extend_from_slice(part);
                        name.push(b'/');
                        let through = match self.resolve_listing(Some(&name)) {
                            Some(t) => t,
                            None => continue,
                        };
                        if fs.stat(&through).await.is_ok_and(|m| m.is_dir()) {
                            next.push((name, through));
                        }
                    }
                }
                places = next;
            }
        } else {
            let dir_arg: &[u8] = match prefix {
                [] => b".",
                [b'/'] => b"/",
                p => p.get(..p.len().saturating_sub(1))?,
            };
            let Some(dir) = self.resolve_listing(Some(dir_arg)) else {
                return nothing();
            };
            places.push((prefix.to_vec(), dir));
        }
        let mut out = GlobMatches::default();
        // Lines still to be listed: matches and expanded entries share one limit.
        let mut left = max;
        // A pattern of `NLST` that begins with a dot takes the hidden files too.
        let dot_pattern = pat.first() == Some(&b'.');
        let dots = nlst && g.nlst_dot_patterns && dot_pattern;
        // Whether the hidden files can match at all.
        let hidden = dots || (all && (dot_pattern || !g.dot_files_need_dot));
        for (shown, dir) in places {
            let entries = if nlst && p.listing.nlst_directory_order {
                let listed = match fs.stat(&dir).await {
                    Ok(m) if self.may(&m, 4) && self.may_reach(fs.as_ref(), &dir).await => {
                        self.readdir_entries(fs.as_ref(), &dir, &m, dots).await
                    }
                    _ => Vec::new(),
                };
                let mut listed = listed;
                listed.retain(|e| hidden || e.name.first() != Some(&b'.'));
                listed
            } else {
                let mut entries = self.readable_entries(fs.as_ref(), &dir).await;
                // `ls -a .*` matches `.` and `..` too.
                if g.dot_files_need_dot
                    && all
                    && dot_pattern
                    && let Ok(m) = fs.stat(&dir).await
                    && self.may(&m, 4)
                    && self.may_reach(fs.as_ref(), &dir).await
                {
                    entries = self.readdir_entries(fs.as_ref(), &dir, &m, true).await;
                }
                listing::prepare(&p.listing, entries, hidden)
            };
            for e in entries {
                if left == 0 {
                    break;
                }
                if !crate::dirlist::glob_match_opts(pat, &e.name, g.braces, g.brackets) {
                    continue;
                }
                let children = if g.expand_directories && e.meta.is_dir() {
                    let child = dir.join(&e.name);
                    let list = if self.may(&e.meta, 4) {
                        fs.list(&child, left).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let mut list = listing::prepare(&p.listing, list, all);
                    list.truncate(left);
                    left = left.saturating_sub(list.len());
                    Some(list)
                } else {
                    left = left.saturating_sub(1);
                    None
                };
                out.matches.push(GlobMatch {
                    prefix: shown.clone(),
                    entry: e,
                    children,
                });
            }
            out.dir.get_or_insert(dir);
        }
        if nlst && g.nlst_reverse_order {
            out.matches.reverse();
        }
        if out.matches.is_empty()
            && let Some(r) = no_match()
        {
            return Some(Err(r));
        }
        Some(Ok(out))
    }

    /// The entries of a directory the session may read and reach; none otherwise.
    async fn readable_entries(&mut self, fs: &dyn FtpFileSystem, dir: &FtpPath) -> Vec<DirEntry> {
        let readable = fs.stat(dir).await.is_ok_and(|m| self.may(&m, 4));
        if !readable || !self.may_reach(fs, dir).await {
            return Vec::new();
        }
        fs.list(dir, self.persona.limits.max_listing_entries)
            .await
            .unwrap_or_default()
    }

    /// The entries of a directory in the order `readdir` returns them, with `.` and `..`
    /// when `dots`.
    async fn readdir_entries(
        &mut self,
        fs: &dyn FtpFileSystem,
        dir: &FtpPath,
        meta: &FileMeta,
        dots: bool,
    ) -> Vec<DirEntry> {
        let mut entries = Vec::new();
        if dots {
            // The jail root is its own parent, as in a chroot.
            let parent = if *dir == self.root {
                meta.clone()
            } else {
                fs.stat(&dir.parent())
                    .await
                    .unwrap_or_else(|_| meta.clone())
            };
            for (name, meta) in [(b".".as_slice(), meta.clone()), (b"..", parent)] {
                entries.push(DirEntry {
                    name: name.to_vec(),
                    meta,
                });
            }
        }
        entries.extend(
            fs.list(dir, self.persona.limits.max_listing_entries)
                .await
                .unwrap_or_default(),
        );
        if let Some(order) = fs.directory_order(dir).await {
            let rank: BTreeMap<&[u8], usize> = order
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_slice(), i))
                .collect();
            entries.sort_by_key(|e| rank.get(e.name.as_slice()).copied().unwrap_or(usize::MAX));
        }
        entries
    }

    /// The `-R` part of `LIST`: each subdirectory under its own heading.
    async fn list_below(
        &mut self,
        fs: &dyn FtpFileSystem,
        top: &FtpPath,
        given: Option<&[u8]>,
        all: bool,
        body: &mut Vec<u8>,
    ) -> u32 {
        let p = Arc::clone(&self.persona);
        let max = p.limits.max_listing_entries;
        let eol = p.listing.line_ending.bytes();
        let mut lines = 0u32;
        let mut left = max;
        let given = given.filter(|g| !(p.listing.recursive_dot_is_bare && *g == b"."));
        let head = given.map_or_else(Vec::new, |g| {
            let mut v = g.to_vec();
            if v.last() != Some(&b'/') {
                v.push(b'/');
            }
            v
        });
        // Depth first, in the listing's order.
        let mut stack: Vec<(Vec<u8>, FtpPath, usize)> = Vec::new();
        let children = |entries: Vec<DirEntry>, head: &[u8], dir: &FtpPath, depth: usize| {
            listing::prepare(&p.listing, entries, all)
                .into_iter()
                .filter(|e| e.meta.is_dir())
                .rev()
                .map(|e| {
                    let mut name = head.to_vec();
                    name.extend_from_slice(&e.name);
                    (name, dir.join(&e.name), depth)
                })
                .collect::<Vec<_>>()
        };
        let entries = self.readable_entries(fs, top).await;
        stack.extend(children(entries, &head, top, 1));
        while let Some((name, dir, depth)) = stack.pop() {
            if left == 0 {
                break;
            }
            // A directory that may not be read is left out altogether.
            if !fs.stat(&dir).await.is_ok_and(|m| self.may(&m, 4)) {
                continue;
            }
            let none = listing::parse_list_args_with(None, p.listing.flags, "");
            let Ok((list, _, _)) = self.long_lines(&dir, None, &none, all, false).await else {
                continue;
            };
            body.extend_from_slice(eol);
            body.extend(name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
            body.push(b':');
            body.extend_from_slice(eol);
            for l in list.into_iter().take(left) {
                body.extend_from_slice(&l);
                body.extend_from_slice(eol);
                lines = lines.saturating_add(1);
                left = left.saturating_sub(1);
            }
            left = left.saturating_sub(1);
            if depth < MAX_RECURSION {
                let entries = self.readable_entries(fs, &dir).await;
                let mut below = name.clone();
                below.push(b'/');
                stack.extend(children(entries, &below, &dir, depth + 1));
            }
        }
        lines
    }

    async fn list_body(&mut self, arg: Option<&[u8]>) -> Result<Listed, Refused> {
        let p = Arc::clone(&self.persona);
        let mut args = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        );
        args.path = args.path.map(|a| self.expand_home(&a).into_owned());
        args.hide_dot_names = p.listing.hidden_names_need_all && !args.all;
        args.empty_for_link_slash = p.listing.link_argument_from_cwd;
        if let Some(given) = &args.path
            && let Some(found) = self.glob_entries(given, args.all, false).await
        {
            let found = found?;
            let now = self.now_unix();
            let eol = p.listing.line_ending.bytes();
            let mut body = Vec::new();
            let mut n = 0u32;
            for m in &found.matches {
                match &m.children {
                    Some(list) => {
                        for c in list {
                            body.extend_from_slice(&listing::long_line(
                                &p.listing, &c.name, &c.meta, now,
                            ));
                            body.extend_from_slice(eol);
                            n = n.saturating_add(1);
                        }
                    }
                    None => {
                        let mut name = m.prefix.clone();
                        name.extend_from_slice(&m.entry.name);
                        let style = listing::LineStyle {
                            numeric: args.numeric,
                            human: args.human,
                            classify: args.classify,
                            target_suffix: None,
                        };
                        body.extend_from_slice(&listing::styled_line(
                            &p.listing,
                            &name,
                            &m.entry.meta,
                            now,
                            style,
                        ));
                        body.extend_from_slice(eol);
                        n = n.saturating_add(1);
                    }
                }
            }
            return Ok(Listed::new(body, n, found.dir));
        }
        let target = self.resolve_listing(args.path.as_deref());
        let found = match &target {
            Some(t) => {
                self.long_lines(t, args.path.as_deref(), &args, args.all, args.directory)
                    .await
            }
            None => Err(FsError::NotFound),
        };
        let (lines, entries, is_file) = match found {
            Ok(l) => l,
            Err(e) => {
                if let Some(r) = &p.listing.missing_after_data {
                    let mut out = Listed::new(Vec::new(), 0, target);
                    out.failed = Some((r.clone(), e));
                    return Ok(out);
                }
                if let Some(r) = &p.listing.missing {
                    return Err((r.clone(), Some(e)));
                }
                return Ok(Listed::new(Vec::new(), 0, target));
            }
        };
        let eol = p.listing.line_ending.bytes();
        let mut body = Vec::new();
        for l in &lines {
            body.extend_from_slice(l);
            body.extend_from_slice(eol);
        }
        let mut n = u32::try_from(entries).unwrap_or(u32::MAX);
        if p.listing.recursive
            && args.recursive
            && !args.directory
            && !is_file
            && let (Some(t), Some(fs)) = (&target, self.fs())
        {
            let below = self
                .list_below(fs.as_ref(), t, args.path.as_deref(), args.all, &mut body)
                .await;
            n = n.saturating_add(below);
        }
        Ok(Listed::new(body, n, target))
    }

    async fn nlst_body(&mut self, arg: Option<&[u8]>) -> Result<Listed, Refused> {
        let p = Arc::clone(&self.persona);
        let mut args = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        );
        // What the reply names when nothing is there is what was given.
        args.path = args.path.map(|a| self.expand_home(&a).into_owned());
        if let Some(given) = &args.path
            && let Some(found) = self.glob_entries(given, args.all, true).await
        {
            let found = found?;
            let eol = p.listing.line_ending.bytes();
            let mut body = Vec::new();
            let mut n = 0u32;
            let mut push = |name: &[u8]| {
                body.extend(name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
                body.extend_from_slice(eol);
                n = n.saturating_add(1);
            };
            for m in &found.matches {
                let mut name = m.prefix.clone();
                name.extend_from_slice(&m.entry.name);
                match &m.children {
                    Some(list) => {
                        for c in list {
                            let mut full = name.clone();
                            full.push(b'/');
                            full.extend_from_slice(&c.name);
                            push(&full);
                        }
                    }
                    None => push(&name),
                }
            }
            return Ok(Listed::new(body, n, found.dir));
        }
        args.directory &= !p.listing.nlst_ignores_directory_flag;
        let target = self.resolve_listing(args.path.as_deref());
        let fs = self.fs();
        let meta = match (&target, &fs) {
            (Some(t), Some(fs)) => self.examine(fs.as_ref(), t).await,
            _ => Err(FsError::NotFound),
        };
        let meta = meta.and_then(|m| {
            if !m.is_dir() || args.directory || self.may(&m, 4) || p.listing.unreadable_is_empty {
                Ok(m)
            } else {
                Err(FsError::PermissionDenied)
            }
        });
        let (t, fs, meta) = match (&target, fs, meta) {
            (Some(t), Some(fs), Ok(meta)) => (t, fs, meta),
            (_, _, meta) => {
                let why = meta.err().unwrap_or(FsError::NotFound);
                if let Some(r) = &p.listing.missing {
                    return Err((r.clone(), Some(why)));
                }
                return Ok(Listed::new(Vec::new(), 0, target));
            }
        };
        let eol = p.listing.line_ending.bytes();
        let mut names: Vec<Vec<u8>> = Vec::new();
        if meta.is_dir() && !args.directory {
            let entries = if !self.may(&meta, 4) {
                Vec::new()
            } else if p.listing.nlst_directory_order {
                let dots = args.all
                    && p.listing.dot_entries
                    && !(args.almost_all && p.listing.almost_all_without_dots);
                let mut entries = self.readdir_entries(fs.as_ref(), t, &meta, dots).await;
                let hidden = match p.listing.hidden {
                    HiddenFiles::Never => false,
                    HiddenFiles::WithAllFlag => args.all,
                    HiddenFiles::Always => true,
                };
                entries.retain(|e| hidden || e.name.first() != Some(&b'.'));
                entries
            } else {
                let entries = fs
                    .list(t, p.limits.max_listing_entries)
                    .await
                    .unwrap_or_default();
                listing::prepare(&p.listing, entries, args.all)
            };
            let prefix = args.path.as_deref().filter(|_| p.listing.nlst_prefix);
            let prefix = prefix.and_then(|given| {
                let mut head = given;
                if p.listing.nlst_drops_dot_slash {
                    while let Some(rest) = head.strip_prefix(b"./") {
                        head = rest;
                    }
                    if head.is_empty() || head == b"." {
                        return None;
                    }
                    loop {
                        if head.len() > 1 && head.last() == Some(&b'/') {
                            head = head.get(..head.len().saturating_sub(1)).unwrap_or(head);
                        } else if head.len() > 2 && head.ends_with(b"/.") {
                            head = head.get(..head.len().saturating_sub(2)).unwrap_or(head);
                        } else {
                            break;
                        }
                    }
                }
                let mut n = head.to_vec();
                if n.last() != Some(&b'/') {
                    n.push(b'/');
                }
                Some(n)
            });
            for e in entries {
                if p.listing.nlst_skips_dangling_links
                    && matches!(e.meta.kind, FileKind::Symlink { .. })
                    && fs.stat(&t.join(&e.name)).await.is_err()
                {
                    continue;
                }
                match &prefix {
                    Some(head) => {
                        let mut n = head.clone();
                        n.extend_from_slice(&e.name);
                        names.push(n);
                    }
                    None => names.push(e.name),
                }
            }
        } else {
            names.push(
                args.path
                    .clone()
                    .or_else(|| t.name().map(<[u8]>::to_vec))
                    .unwrap_or_else(|| b".".to_vec()),
            );
        }
        let mut body = Vec::new();
        for n in &names {
            body.extend(n.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
            body.extend_from_slice(eol);
        }
        let n = u32::try_from(names.len()).unwrap_or(u32::MAX);
        Ok(Listed::new(body, n, target))
    }

    async fn mlsd_body(&mut self, arg: Option<&[u8]>) -> Result<Listed, Refused> {
        let p = Arc::clone(&self.persona);
        let Some(m) = &p.mlst else {
            return Err((p.replies.not_implemented.clone(), None));
        };
        let target = self.resolve_listing(arg);
        let fs = self.fs();
        let meta = match (&target, &fs) {
            (Some(t), Some(fs)) => self.examine(fs.as_ref(), t).await,
            _ => Err(FsError::NotFound),
        };
        let missing = m.mlsd_not_found.as_ref().unwrap_or(&m.not_found);
        let (t, fs, meta) = match (target.clone(), fs, meta) {
            (Some(t), Some(fs), Ok(meta)) => (t, fs, meta),
            (_, _, meta) => {
                let why = meta.err().unwrap_or(FsError::NotFound);
                return Err((missing.clone(), Some(why)));
            }
        };
        if !meta.is_dir() {
            return Err((m.mlsd_not_dir.clone(), Some(FsError::NotADirectory)));
        }
        if !self.may(&meta, 4) {
            return Err((missing.clone(), Some(FsError::PermissionDenied)));
        }
        let entries = if m.directory_order {
            self.readdir_entries(fs.as_ref(), &t, &meta, true).await
        } else {
            let parent = fs.stat(&t.parent()).await.unwrap_or_else(|_| meta.clone());
            let mut entries = vec![
                DirEntry {
                    name: b".".to_vec(),
                    meta: meta.clone(),
                },
                DirEntry {
                    name: b"..".to_vec(),
                    meta: parent,
                },
            ];
            let listed = fs
                .list(&t, p.limits.max_listing_entries)
                .await
                .unwrap_or_default();
            entries.extend(listing::prepare(&p.listing, listed, true));
            entries
        };
        let writable_dir = self.can_write(&t.join(b"x"), true);
        let eol = p.listing.line_ending.bytes();
        let mut body = Vec::new();
        let mut n = 0u32;
        for e in entries {
            let (kind, path) = match e.name.as_slice() {
                b"." if m.mlsd_cdir => (MlsKind::Cdir, t.clone()),
                b".." if m.mlsd_pdir => (MlsKind::Pdir, t.parent()),
                b"." | b".." => continue,
                name => (MlsKind::Entry, t.join(name)),
            };
            // What the permissions and `unique` of an entry are about: itself, or for a
            // link listed as one, what it leads to.
            let (mut about, mut meant) = (path.clone(), e.meta.clone());
            if m.links_as_links
                && kind == MlsKind::Entry
                && matches!(e.meta.kind, FileKind::Symlink { .. })
            {
                let walk = fs.walk(&path, true).await;
                let Ok(found) = walk.node else { continue };
                (about, meant) = (walk.path, found);
            }
            let mut who = self.fact_who(m, &about, &meant);
            let may = if kind == MlsKind::Entry {
                self.can_write(&about, !meant.is_dir())
            } else {
                writable_dir
            };
            let by_mode = self.unix.is_some() && p.unix_writes;
            who.writable = may && (!by_mode || self.may(&meant, 2));
            let facts = listing::facts(
                m,
                &self.mlst_enabled,
                &e.meta,
                kind,
                &about.to_bytes(),
                &who,
            );
            body.extend_from_slice(&facts);
            body.push(b' ');
            body.extend(e.name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
            body.extend_from_slice(eol);
            n = n.saturating_add(1);
        }
        Ok(Listed::new(body, n, Some(t)))
    }

    // -----------------------------------------------------------------------------------------
    // Downloads
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn cmd_retr(&mut self, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let offset = std::mem::take(&mut self.rest);
        if let Some(r) = self.transfer_precheck() {
            return self.reply(&r, &x).await;
        }
        let Some(given) = arg else {
            let r = p
                .replies
                .missing_argument
                .clone()
                .unwrap_or_else(|| p.transfer.not_found.clone());
            return self.reply(&r, &x).await;
        };
        if offset > 0
            && self.xtype == XferType::Ascii
            && let Some(r) = &p.transfer.ascii_resume_refused
        {
            return self.reply(r, &x).await;
        }
        let found = self.resolve_path(given);
        let fs = self.fs();
        let (Some(target), Some(fs)) = (found, fs) else {
            return self
                .refused(&p.transfer.not_found, &x, &FsError::NotFound)
                .await;
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        let meta = match self.examine(fs.as_ref(), &target).await {
            Ok(m) => m,
            Err(e) => return self.refused(&p.transfer.not_found, &x, &e).await,
        };
        if meta.is_dir() {
            let r = p
                .transfer
                .is_directory
                .clone()
                .unwrap_or_else(|| p.transfer.not_found.clone());
            return self.refused(&r, &x, &FsError::IsADirectory).await;
        }
        if !self.may(&meta, 4) {
            let r = p.transfer.denied.as_ref().unwrap_or(&p.transfer.not_found);
            return self.refused(r, &x, &FsError::PermissionDenied).await;
        }
        let x = Extra {
            size: Some(meta.size),
            offset: Some(offset),
            ..x
        };
        if offset > meta.size
            && let Some(r) = &p.transfer.restart_beyond_end
        {
            return self.reply(r, &x).await;
        }
        let replies = match &p.transfer.retr_nothing_left {
            Some(r) if offset >= meta.size => r.clone(),
            _ => p.transfer.retr.clone(),
        };
        let mut data = match self.begin_transfer(&replies, &x).await {
            Ok(d) => d,
            Err(flow) => return flow,
        };
        let ascii = self.xtype == XferType::Ascii;
        let convert = ascii && p.transfer.ascii_download == AsciiDownload::LfToCrlf;
        let chunk = p.limits.data_chunk_bytes;
        let mut hasher = Sha256::new();
        let mut pos = offset;
        let mut read = 0u64;
        let mut last_cr = false;
        let mut encoder = self.encoder();
        let (mut w, mut pre) = self.start_watch(Kind::Download, "RETR", &shown);
        w.size = Some(meta.size);
        let ended = loop {
            if let Some(abort) = pre.take() {
                break abort;
            }
            let bytes = match fs.read(&target, pos, chunk).await {
                Ok(b) => b,
                Err(_) => break Ended::Broken,
            };
            if bytes.is_empty() {
                break self.send_end(&mut data, encoder.take(), &mut w).await;
            }
            hasher.update(&bytes);
            read = read.saturating_add(bytes.len() as u64);
            pos = pos.saturating_add(bytes.len() as u64);
            let step = if convert {
                let out = lf_to_crlf(&bytes, &mut last_cr);
                self.send_piece(&mut data, &out, encoder.as_mut(), &mut w)
                    .await
            } else {
                self.send_piece(&mut data, &bytes, encoder.as_mut(), &mut w)
                    .await
            };
            if !matches!(step, Step::Done(())) {
                break step_end(step);
            }
        };
        self.downloads = self.downloads.saturating_add(1);
        self.bytes_downloaded = self.bytes_downloaded.saturating_add(read);
        self.emit(FtpEventKind::Download {
            path: target.display_lossy(),
            offset,
            size: meta.size,
            bytes: read,
            sha256: hex::encode(hasher.finalize()),
            ascii,
            complete: matches!(ended, Ended::Complete),
        });
        let x = Extra {
            bytes: Some(read),
            ..x
        };
        self.finish_transfer(data, ended, &replies, &x, w, false)
            .await
    }

    // -----------------------------------------------------------------------------------------
    // Uploads
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn cmd_store(&mut self, verb: &str, arg: Option<&[u8]>) -> Flow {
        let p = Arc::clone(&self.persona);
        let x = Extra {
            arg,
            ..Extra::default()
        };
        let offset = std::mem::take(&mut self.rest);
        let (replies, mode) = match verb {
            "APPE" => (p.transfer.appe.clone(), WriteMode::Append),
            "STOU" => (p.transfer.stou.clone(), WriteMode::Unique),
            _ => (Some(p.transfer.stor.clone()), WriteMode::Store),
        };
        let Some(replies) = replies else {
            return Flow::Continue;
        };
        if let Some(r) = self.transfer_precheck() {
            return self.reply(&r, &x).await;
        }
        if offset > 0
            && mode == WriteMode::Unique
            && let Some(r) = &p.transfer.stou_after_restart
        {
            return self.reply(r, &x).await;
        }
        let naming = p.transfer.stou_naming.as_ref();
        let stou_given = arg.filter(|_| naming.is_some_and(|n| n.use_argument));
        let (target, name_raw) = if mode == WriteMode::Unique && stou_given.is_none() {
            let ctx = RenderContext {
                user: self.user_raw.as_deref(),
                arg,
                ..RenderContext::new(
                    self.env.as_ref(),
                    &self.conn,
                    &p.identity.hostname,
                    p.date_format.as_ref(),
                )
            };
            let name: Vec<u8> = p
                .transfer
                .stou_name
                .render(&ctx)
                .into_iter()
                .map(|b| if b == b'/' { b'_' } else { b })
                .collect();
            (Some(self.cwd.join(&name)), arg.map_or(name, <[u8]>::to_vec))
        } else {
            let Some(given) = arg else {
                let r = p
                    .replies
                    .missing_argument
                    .clone()
                    .unwrap_or_else(|| p.transfer.upload_denied.clone());
                return self.reply(&r, &x).await;
            };
            (self.resolve_path(given), given.to_vec())
        };
        let fs = self.fs();
        let (Some(mut target), Some(fs)) = (target, fs) else {
            return self
                .refused(&p.transfer.upload_denied, &x, &FsError::NotFound)
                .await;
        };
        let mut name_raw = name_raw;
        if mode == WriteMode::Unique
            && let Some(n) = naming
        {
            // The first free name among `name`, `name` + suffix(1), … (`max_tries` in all).
            let base = target.name().map(<[u8]>::to_vec).unwrap_or_default();
            let parent = target.parent();
            let mut free = None;
            let first = u32::from(n.suffix_default && stou_given.is_none());
            for i in first..n.max_tries.saturating_add(first) {
                let candidate = if i == 0 {
                    target.clone()
                } else {
                    let mut name = base.clone();
                    name.extend_from_slice(
                        n.collision_suffix.replace("{n}", &i.to_string()).as_bytes(),
                    );
                    parent.join(&name)
                };
                if fs.stat(&candidate).await.is_err() {
                    free = Some(candidate);
                    break;
                }
            }
            let Some(free) = free else {
                return self.reply(&p.transfer.upload_denied, &x).await;
            };
            if free != target {
                if let Some(nm) = free.name() {
                    let mut shown = name_raw.clone();
                    let cut = shown.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
                    shown.truncate(cut);
                    shown.extend_from_slice(nm);
                    name_raw = shown;
                }
                target = free;
            }
        }
        let shown = self.display(&target);
        // With `stou_naming`, `{arg}` in the STOU replies is the name the file gets.
        let chosen = (mode == WriteMode::Unique && naming.is_some()).then(|| name_raw.clone());
        let x = Extra {
            path: Some(&shown),
            offset: Some(offset),
            arg: chosen.as_deref().or(x.arg),
            ..x
        };
        if let Some(e) = self.way_error(fs.as_ref(), &target, verb).await {
            return self.refused(&p.transfer.upload_denied, &x, &e).await;
        }
        if let Some(r) = &p.transfer.upload_onto_directory
            && fs.stat(&target).await.is_ok_and(|m| m.is_dir())
        {
            return self.reply(r, &x).await;
        }
        if !self.can_write(&target, true) {
            let r = p.replies.permission_denied.clone();
            return self.reply(&r, &x).await;
        }
        if !self
            .unix_allows(fs.as_ref(), &target, Change::Content)
            .await
        {
            let why = match self.examine(fs.as_ref(), &target.parent()).await {
                Err(e) => e,
                Ok(_) => FsError::PermissionDenied,
            };
            return self.refused(&p.transfer.upload_denied, &x, &why).await;
        }
        if let Some(r) = &p.transfer.append_restart_denied
            && (mode == WriteMode::Append || (mode == WriteMode::Store && offset > 0))
            && fs.stat(&target).await.is_ok()
        {
            return self.reply(r, &x).await;
        }
        if offset > 0
            && mode != WriteMode::Unique
            && let Some(r) = &p.transfer.restart_beyond_end
        {
            let size = fs.stat(&target).await.map_or(0, |m| m.size);
            if offset > size {
                // The file is made before the offset is looked at.
                let now = self.now_unix();
                if fs.stat(&target).await.is_err()
                    && let Ok(w) = fs.open_write(&target, WriteMode::Store, 0, now).await
                    && w.finish().await.is_ok()
                {
                    self.claim_new(fs.as_ref(), &target, 0o666).await;
                    self.touch_parent(fs.as_ref(), &target).await;
                }
                return self.reply(r, &x).await;
            }
        }
        // The file as it was, where that matters afterwards.
        let before = if p.unix_writes || p.transfer.rest_stor_keeps_tail {
            fs.stat(&target).await.ok()
        } else {
            None
        };
        let now = self.now_unix();
        let mut fs_writer: Option<Box<dyn FileWriter>> =
            match fs.open_write(&target, mode, offset, now).await {
                Ok(w) => Some(w),
                // A store that cannot keep files still captures the upload for evidence.
                Err(FsError::ReadOnly | FsError::Unsupported | FsError::NoSpace) => None,
                Err(e) => return self.refused(&p.transfer.upload_denied, &x, &e).await,
            };
        let info = UploadInfo {
            principal: self.principal_name(),
            path: target.display_lossy(),
            name_raw: name_raw.clone(),
            mode,
            offset,
        };
        let handler = Arc::clone(&self.handler);
        let sink = handler.upload_sink().open(&self.conn, &info).await.ok();
        let mut upload = HashingUpload::new(sink, p.limits.max_upload_bytes);
        let mut data = match self.begin_transfer(&replies, &x).await {
            Ok(d) => d,
            Err(flow) => {
                let (outcome, stored) = upload.finish(false).await;
                self.emit(FtpEventKind::Upload {
                    path: info.path,
                    name_raw,
                    mode,
                    offset,
                    outcome,
                    stored_in_sink: stored,
                    stored_in_fs: false,
                });
                return flow;
            }
        };
        let convert =
            self.xtype == XferType::Ascii && p.transfer.ascii_upload == AsciiUpload::CrlfToLf;
        let mut buf = vec![0u8; p.limits.data_chunk_bytes.max(1)];
        let mut pending_cr = false;
        let mut decoder = {
            let form = self.form();
            (!form.is_plain()).then(|| Decoder::new(form))
        };
        let mut decoded = Vec::new();
        let mut fs_ok = fs_writer.is_some();
        let mut written = 0u64;
        let shown = self.display(&target);
        let (mut w, mut pre) = self.start_watch(Kind::Upload, verb, &shown);
        let ended = loop {
            if let Some(abort) = pre.take() {
                break abort;
            }
            let n = match self.read_watched(&mut data, &mut buf, &mut w).await {
                // Block mode and record structure mark the end of a file themselves.
                Step::Done(0) if decoder.as_ref().is_some_and(|d| !d.may_end()) => {
                    break Ended::Broken;
                }
                Step::Done(0) => break Ended::Complete,
                Step::Done(n) => n,
                other => break step_end(other),
            };
            let mut chunk = buf.get(..n).unwrap_or(&[]);
            let mut marked_end = false;
            let mut broken = false;
            if let Some(d) = decoder.as_mut() {
                decoded.clear();
                broken = d.push(chunk, &mut decoded).is_err();
                marked_end = d.done();
                chunk = &decoded;
            }
            let kept = upload.write(chunk).await;
            if let Some(fw) = fs_writer.as_mut()
                && !kept.is_empty()
            {
                let res = if convert {
                    let out = crlf_to_lf(kept, &mut pending_cr);
                    written = written.saturating_add(out.len() as u64);
                    fw.write(&out).await
                } else {
                    written = written.saturating_add(kept.len() as u64);
                    fw.write(kept).await
                };
                if res.is_err() {
                    fs_writer = None;
                    fs_ok = false;
                }
            }
            if upload.truncated()
                && let OverCap::Abort { reply } = &p.transfer.over_cap
            {
                break Ended::OverCap(reply.clone());
            }
            if broken {
                break Ended::Broken;
            }
            if marked_end {
                break Ended::Complete;
            }
            if let Some(i) = self.look_for_commands(&mut w).await {
                break step_end(i.step::<()>());
            }
        };
        let mut stored_in_fs = false;
        if let Some(mut fw) = fs_writer.take() {
            let mut tail_ok = if pending_cr {
                written = written.saturating_add(1);
                fw.write(b"\r").await.is_ok()
            } else {
                true
            };
            if p.transfer.rest_stor_keeps_tail
                && mode == WriteMode::Store
                && offset > 0
                && let Some(old) = &before
            {
                // The old content is still there until the writer is finished.
                let end = old.size.min(p.limits.max_upload_bytes);
                let mut at = offset.saturating_add(written);
                while tail_ok && at < end {
                    let want = usize::try_from((end - at).min(64 * 1024)).unwrap_or(0);
                    match fs.read(&target, at, want).await {
                        Ok(chunk) if !chunk.is_empty() => {
                            at = at.saturating_add(chunk.len() as u64);
                            tail_ok = fw.write(&chunk).await.is_ok();
                        }
                        _ => break,
                    }
                }
            }
            stored_in_fs = fw.finish().await.is_ok() && tail_ok && fs_ok;
            if stored_in_fs && before.is_none() {
                self.claim_new(fs.as_ref(), &target, 0o666).await;
                self.touch_parent(fs.as_ref(), &target).await;
            }
        }
        let complete = matches!(ended, Ended::Complete);
        let (outcome, stored_in_sink) = upload.finish(complete).await;
        let received = outcome.size;
        self.uploads = self.uploads.saturating_add(1);
        self.bytes_uploaded = self.bytes_uploaded.saturating_add(received);
        self.emit(FtpEventKind::Upload {
            path: info.path,
            name_raw,
            mode,
            offset,
            outcome,
            stored_in_sink,
            stored_in_fs,
        });
        let x = Extra {
            bytes: Some(received),
            size: Some(received),
            ..x
        };
        self.finish_transfer(data, ended, &replies, &x, w, true)
            .await
    }
}

fn step_end<T>(s: Step<T>) -> Ended {
    match s {
        Step::Done(_) => Ended::Complete,
        Step::Abort { raw, ending } => Ended::Abort { raw, ending },
        Step::Broken(e) => {
            tracing::debug!(error = %e, "data connection broke");
            Ended::Broken
        }
        Step::Stalled => Ended::Stalled,
        Step::SessionLimit => Ended::SessionLimit,
        Step::Shutdown => Ended::Shutdown,
        Step::Closed(reason) => Ended::Closed(reason),
    }
}

/// TYPE A download conversion: every LF not preceded by CR becomes CR LF. `last_cr` carries
/// the state across chunks.
pub(crate) fn lf_to_crlf(input: &[u8], last_cr: &mut bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().saturating_add(input.len() / 16));
    for &b in input {
        if b == b'\n' && !*last_cr {
            out.push(b'\r');
        }
        out.push(b);
        *last_cr = b == b'\r';
    }
    out
}

/// TYPE A upload conversion: CR LF becomes LF. A CR at the end of a chunk is held in
/// `pending_cr` until the next byte is known.
pub(crate) fn crlf_to_lf(input: &[u8], pending_cr: &mut bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().saturating_add(1));
    for &b in input {
        if *pending_cr {
            *pending_cr = false;
            if b != b'\n' {
                out.push(b'\r');
            }
        }
        if b == b'\r' {
            *pending_cr = true;
        } else {
            out.push(b);
        }
    }
    out
}

/// `s` without the bytes a backslash takes literally (and without the backslashes).
fn without_escaped(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.iter();
    while let Some(&b) = bytes.next() {
        if b == b'\\' {
            bytes.next();
        } else {
            out.push(b);
        }
    }
    out
}

/// Whether `s` holds a `[` with a `]` somewhere after it.
fn has_class(s: &[u8]) -> bool {
    s.iter()
        .position(|&b| b == b'[')
        .is_some_and(|i| s.iter().skip(i.saturating_add(2)).any(|&b| b == b']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_download_conversion() {
        let mut cr = false;
        assert_eq!(lf_to_crlf(b"a\nb\r\nc", &mut cr), b"a\r\nb\r\nc");
        let mut cr = false;
        let mut out = lf_to_crlf(b"a\r", &mut cr);
        out.extend(lf_to_crlf(b"\nb\n", &mut cr));
        assert_eq!(out, b"a\r\nb\r\n");
    }

    #[test]
    fn ascii_upload_conversion() {
        let mut p = false;
        assert_eq!(crlf_to_lf(b"a\r\nb\rc", &mut p), b"a\nb\rc");
        assert!(!p);
        let mut p = false;
        let mut out = crlf_to_lf(b"a\r", &mut p);
        assert!(p);
        out.extend(crlf_to_lf(b"\nb", &mut p));
        assert_eq!(out, b"a\nb");
    }
}
