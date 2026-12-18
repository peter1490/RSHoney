//! Data transfers: listings, downloads and uploads over the data connection, with the control
//! connection watched for `ABOR` while data flows.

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
use crate::fs::{DirEntry, FileWriter, FsError, WriteMode};
use crate::listing::{self, MlsKind};
use crate::path::{self, FtpPath};
use crate::persona::{
    AsciiDownload, AsciiUpload, ForeignPeers, ListArgument, OverCap, TransferReplies,
};
use crate::reply::Reply;
use crate::session::{DataSetup, Extra, Flow, Session, XferType, peer_matches, stream_end};
use crate::template::RenderContext;
use crate::upload::{HashingUpload, UploadInfo};

/// What a wildcard listing operand matched.
#[derive(Default)]
struct GlobMatches {
    /// Directory part of the operand as given, with its final `/` (empty for none).
    prefix: Vec<u8>,
    /// The directory searched.
    dir: Option<FtpPath>,
    /// Matching entries; a directory to expand comes with its own entries.
    matches: Vec<(DirEntry, Option<Vec<DirEntry>>)>,
}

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
}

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
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    Broken(String),
    Stalled,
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
    Stop,
    Ended(EndReason),
}

/// How a transfer ended (before replies).
enum Ended {
    Complete,
    Abort {
        raw: Vec<u8>,
        ending: LineEndingSeen,
    },
    Broken,
    Stalled,
    OverCap(Reply),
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

    fn control_signal(&mut self, r: Result<(), StreamError>) -> CtlSignal {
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
        if verb.as_deref() == Some("ABOR") && p.commands.abor.is_some() {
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
            && p.commands
                .stat
                .as_ref()
                .is_some_and(|s| s.during_transfer.is_some())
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
        // Any other command waits until the transfer ends.
        CtlSignal::Stop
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
        let Some(r) = p
            .commands
            .stat
            .as_ref()
            .and_then(|s| s.during_transfer.as_ref())
        else {
            return;
        };
        let outer = std::mem::take(&mut self.replies_this_cmd);
        let x = Extra {
            bytes: Some(w.moved),
            command: Some("STAT"),
            ..Extra::default()
        };
        let flow = self.reply(r, &x).await;
        let codes = std::mem::replace(&mut self.replies_this_cmd, outer);
        self.deferred.push(FtpEventKind::Command {
            verb: "STAT".into(),
            raw,
            redacted: false,
            line_ending: ending,
            replies: codes,
        });
        self.commands = self.commands.saturating_add(1);
        if let Flow::Close(reason) = flow {
            w.stopped = true;
            w.end = Some(reason);
        }
    }

    /// Examines a control line already buffered: answers `STAT`, returns an abort request.
    async fn buffered_signal(&mut self, w: &mut Watch) -> Option<(Vec<u8>, LineEndingSeen)> {
        while !w.stopped && self.ctl.buffered() > 0 {
            match self.control_signal(Ok(())) {
                CtlSignal::Status { raw, ending, total } => {
                    self.status_during_transfer(raw, ending, total, w).await;
                }
                CtlSignal::Continue => return None,
                other => return self.apply_signal(other, w),
            }
        }
        None
    }

    /// Applies a control signal; returns an abort request.
    fn apply_signal(&mut self, s: CtlSignal, w: &mut Watch) -> Option<(Vec<u8>, LineEndingSeen)> {
        match s {
            // Answered by the watched data operation, which can write.
            CtlSignal::Continue | CtlSignal::Status { .. } => None,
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
    fn start_watch(&mut self) -> (Watch, Option<Ended>) {
        let mut w = Watch::default();
        if self.persona.timeouts.data_stall_periodic {
            let period = Duration::from_secs(self.persona.timeouts.data_stall_secs);
            w.next_check = Some(Instant::now() + period);
        }
        if !self.persona.transfer.watch_abor {
            // Commands wait in the buffer until the transfer ends.
            w.stopped = true;
            return (w, None);
        }
        let s = self.control_signal(Ok(()));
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
        loop {
            if let Some((raw, ending)) = self.buffered_signal(w).await {
                return Step::Abort { raw, ending };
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
                r = self.ctl.read_once(), if !w.stopped => {
                    let s = self.control_signal(r);
                    if let Some((raw, ending)) = self.apply_signal(s, w) {
                        return Step::Abort { raw, ending };
                    }
                }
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
        loop {
            if let Some((raw, ending)) = self.buffered_signal(w).await {
                return Step::Abort { raw, ending };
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
                r = self.ctl.read_once(), if !w.stopped => {
                    let s = self.control_signal(r);
                    if let Some((raw, ending)) = self.apply_signal(s, w) {
                        return Step::Abort { raw, ending };
                    }
                }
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
            DataSetup::Passive { mut listener } => {
                let deadline = Instant::now() + connect;
                let mut foreign = 0u32;
                loop {
                    match tokio::time::timeout_at(deadline, listener.accept()).await {
                        Err(_) => {
                            self.data_event(
                                DataDirection::Passive,
                                None,
                                DataOutcome::Timeout,
                                false,
                            );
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
                let res = tokio::time::timeout(
                    connect,
                    handler.data_channels().connect_active(&self.conn, target),
                )
                .await;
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
        let opening = match self.xtype {
            XferType::Ascii => &replies.opening_ascii,
            XferType::Image => &replies.opening_binary,
        };
        let before = self.persona.transfer.mark_before_connect;
        if before && let Flow::Close(r) = self.reply(opening, x).await {
            return Err(Flow::Close(r));
        }
        let connected = match self.connect_data(setup).await {
            Ok(c) => c,
            Err(f) => return Err(self.open_failed(f, x).await),
        };
        let late = self.prot_private
            && self
                .persona
                .tls
                .as_ref()
                .is_some_and(|t| t.data_handshake_after_mark);
        let opening = replies.already_open.as_ref().unwrap_or(opening);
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
    ) -> Flow {
        let p = Arc::clone(&self.persona);
        let flow = match ended {
            Ended::Complete => {
                let wt = Duration::from_secs(p.limits.write_timeout_secs);
                let _ = tokio::time::timeout(wt, async {
                    let _ = data.flush().await;
                    data.shutdown().await
                })
                .await;
                drop(data);
                self.reply(&replies.complete, x).await
            }
            Ended::Abort { raw, ending } => {
                drop(data);
                match p.commands.abor.clone() {
                    Some(a) => {
                        if let Flow::Close(r) = self.reply(&a.aborted, x).await {
                            return Flow::Close(r);
                        }
                        let outer = std::mem::take(&mut self.replies_this_cmd);
                        let flow = self.reply(&a.success, &Extra::default()).await;
                        let codes = std::mem::replace(&mut self.replies_this_cmd, outer);
                        self.deferred.push(FtpEventKind::Command {
                            verb: "ABOR".into(),
                            raw,
                            redacted: false,
                            line_ending: ending,
                            replies: codes,
                        });
                        self.commands = self.commands.saturating_add(1);
                        flow
                    }
                    None => self.reply(&p.transfer.aborted, x).await,
                }
            }
            Ended::Broken => {
                drop(data);
                self.reply(&p.transfer.aborted, x).await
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
        for part in body.chunks(chunk.max(1)) {
            match self.write_watched(data, part, w).await {
                Step::Done(()) => {}
                other => return step_end(other),
            }
        }
        Ended::Complete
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
        let mut unreadable = false;
        let built = match verb {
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
                Ok((body, n, l.dir))
            }
            "NLST" => self.nlst_body(arg).await,
            _ => self.list_body(arg).await,
        };
        let (body, entries, target) = match built {
            Ok(b) => b,
            Err(r) => return self.reply(&r, &x).await,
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
        let shown = target.as_ref().map(|t| self.display(t)).unwrap_or_default();
        let x = Extra {
            path: Some(&shown),
            bytes: Some(body.len() as u64),
            ..x
        };
        let mut data = match self.begin_transfer(&replies, &x).await {
            Ok(d) => d,
            Err(flow) => return flow,
        };
        let (mut w, pre) = self.start_watch();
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
        self.finish_transfer(data, ended, &replies, &x, w).await
    }

    /// Resolves a listing argument; `None` path when it cannot exist.
    fn resolve_listing(&mut self, given: Option<&[u8]>) -> Option<FtpPath> {
        let p = Arc::clone(&self.persona);
        match given {
            Some(a) => {
                let r = path::resolve(&self.cwd, &self.root, a, &p.paths, p.limits.max_path_bytes);
                if !r.shapes.is_empty() {
                    self.path_anomaly(&r.shapes, a);
                }
                r.path
            }
            None => Some(self.cwd.clone()),
        }
    }

    /// The entries a wildcard operand (`listing.glob`) matches: `None` when `given` is not
    /// one. `Ok` holds the operand's directory part as given (with its `/`), the directory,
    /// and the matches with, for each directory to expand, its own entries.
    async fn glob_entries(
        &mut self,
        given: &[u8],
        all: bool,
    ) -> Option<Result<GlobMatches, Reply>> {
        let p = Arc::clone(&self.persona);
        let g = p.listing.glob.as_ref()?;
        if p.listing.argument != ListArgument::Path {
            return None;
        }
        let cut = given.iter().rposition(|&b| b == b'/');
        let (prefix, pat) = match cut {
            Some(i) => (given.get(..=i)?, given.get(i.saturating_add(1)..)?),
            None => (&given[..0], given),
        };
        let wild = |s: &[u8]| {
            s.iter()
                .any(|&b| b == b'*' || b == b'?' || (g.braces && b == b'{'))
        };
        if pat.is_empty() || !wild(pat) || wild(prefix) {
            return None;
        }
        let dir_arg: &[u8] = match prefix {
            [] => b".",
            [b'/'] => b"/",
            p => p.get(..p.len().saturating_sub(1))?,
        };
        let no_match = || g.no_match.clone().or_else(|| p.listing.missing.clone());
        let dir = self.resolve_listing(Some(dir_arg));
        let fs = self.fs();
        let (Some(dir), Some(fs)) = (dir, fs) else {
            return Some(no_match().map_or_else(|| Ok(GlobMatches::default()), Err));
        };
        if !self.may_reach(fs.as_ref(), &dir).await {
            return Some(no_match().map_or_else(|| Ok(GlobMatches::default()), Err));
        }
        let entries = fs
            .list(&dir, p.limits.max_listing_entries)
            .await
            .unwrap_or_default();
        let entries = listing::prepare(&p.listing, entries, all);
        let mut matches = Vec::new();
        for e in entries {
            if !crate::dirlist::glob_match_with(pat, &e.name, g.braces) {
                continue;
            }
            let children = if g.expand_directories && e.meta.is_dir() {
                let child = dir.join(&e.name);
                let list = fs
                    .list(&child, p.limits.max_listing_entries)
                    .await
                    .unwrap_or_default();
                Some(listing::prepare(&p.listing, list, all))
            } else {
                None
            };
            matches.push((e, children));
            if matches.len() >= p.limits.max_listing_entries {
                break;
            }
        }
        if matches.is_empty()
            && let Some(r) = no_match()
        {
            return Some(Err(r));
        }
        Some(Ok(GlobMatches {
            prefix: prefix.to_vec(),
            dir: Some(dir),
            matches,
        }))
    }

    async fn list_body(
        &mut self,
        arg: Option<&[u8]>,
    ) -> Result<(Vec<u8>, u32, Option<FtpPath>), Reply> {
        let p = Arc::clone(&self.persona);
        let args = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        );
        if let Some(given) = &args.path
            && let Some(found) = self.glob_entries(given, args.all).await
        {
            let found = found?;
            let now = self.now_unix();
            let eol = p.listing.line_ending.bytes();
            let mut body = Vec::new();
            let mut n = 0u32;
            for (e, children) in &found.matches {
                match children {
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
                        let mut name = found.prefix.clone();
                        name.extend_from_slice(&e.name);
                        body.extend_from_slice(&listing::long_line(
                            &p.listing, &name, &e.meta, now,
                        ));
                        body.extend_from_slice(eol);
                        n = n.saturating_add(1);
                    }
                }
            }
            return Ok((body, n, found.dir));
        }
        let target = self.resolve_listing(args.path.as_deref());
        let lines = match &target {
            Some(t) => {
                self.long_lines(t, args.path.as_deref(), args.all, args.directory)
                    .await
            }
            None => None,
        };
        let Some((lines, entries)) = lines else {
            if let Some(r) = &p.listing.missing {
                return Err(r.clone());
            }
            return Ok((Vec::new(), 0, target));
        };
        let eol = p.listing.line_ending.bytes();
        let mut body = Vec::new();
        for l in &lines {
            body.extend_from_slice(l);
            body.extend_from_slice(eol);
        }
        let n = u32::try_from(entries).unwrap_or(u32::MAX);
        Ok((body, n, target))
    }

    async fn nlst_body(
        &mut self,
        arg: Option<&[u8]>,
    ) -> Result<(Vec<u8>, u32, Option<FtpPath>), Reply> {
        let p = Arc::clone(&self.persona);
        let args = listing::parse_list_args_with(
            arg,
            p.listing.flags,
            p.listing.honoured_flags.as_deref().unwrap_or("aAd"),
        );
        if let Some(given) = &args.path
            && let Some(found) = self.glob_entries(given, args.all).await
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
            for (e, children) in &found.matches {
                let mut name = found.prefix.clone();
                name.extend_from_slice(&e.name);
                match children {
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
            return Ok((body, n, found.dir));
        }
        let target = self.resolve_listing(args.path.as_deref());
        let fs = self.fs();
        let meta = match (&target, &fs) {
            (Some(t), Some(fs)) => fs.stat(t).await.ok(),
            _ => None,
        };
        let (Some(t), Some(fs), Some(meta)) = (&target, fs, meta) else {
            if let Some(r) = &p.listing.missing {
                return Err(r.clone());
            }
            return Ok((Vec::new(), 0, target));
        };
        let eol = p.listing.line_ending.bytes();
        let mut names: Vec<Vec<u8>> = Vec::new();
        if meta.is_dir() && !args.directory {
            let entries = fs
                .list(t, p.limits.max_listing_entries)
                .await
                .unwrap_or_default();
            let entries = listing::prepare(&p.listing, entries, args.all);
            for e in entries {
                match (&args.path, p.listing.nlst_prefix) {
                    (Some(given), true) => {
                        let mut n = given.clone();
                        if n.last() != Some(&b'/') {
                            n.push(b'/');
                        }
                        n.extend_from_slice(&e.name);
                        names.push(n);
                    }
                    _ => names.push(e.name),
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
        Ok((body, n, target))
    }

    async fn mlsd_body(
        &mut self,
        arg: Option<&[u8]>,
    ) -> Result<(Vec<u8>, u32, Option<FtpPath>), Reply> {
        let p = Arc::clone(&self.persona);
        let Some(m) = &p.mlst else {
            return Err(p.replies.not_implemented.clone());
        };
        let target = self.resolve_listing(arg);
        let fs = self.fs();
        let meta = match (&target, &fs) {
            (Some(t), Some(fs)) => fs.stat(t).await.ok(),
            _ => None,
        };
        let (Some(t), Some(fs), Some(meta)) = (target.clone(), fs, meta) else {
            return Err(m.not_found.clone());
        };
        if !meta.is_dir() {
            return Err(m.mlsd_not_dir.clone());
        }
        let writable_dir = self.can_write(&t.join(b"x"), true);
        let eol = p.listing.line_ending.bytes();
        let mut body = Vec::new();
        let mut n = 0u32;
        let mut push = |facts: Vec<u8>, name: &[u8], body: &mut Vec<u8>| {
            body.extend_from_slice(&facts);
            body.push(b' ');
            body.extend(name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
            body.extend_from_slice(eol);
            n = n.saturating_add(1);
        };
        let full = t.to_bytes();
        if m.mlsd_cdir {
            let f = listing::facts(
                m,
                &self.mlst_enabled,
                &meta,
                MlsKind::Cdir,
                &full,
                writable_dir,
            );
            push(f, b".", &mut body);
        }
        if m.mlsd_pdir {
            let parent = t.parent();
            let pm = fs.stat(&parent).await.unwrap_or_else(|_| meta.clone());
            let f = listing::facts(
                m,
                &self.mlst_enabled,
                &pm,
                MlsKind::Pdir,
                &parent.to_bytes(),
                writable_dir,
            );
            push(f, b"..", &mut body);
        }
        let entries = fs
            .list(&t, p.limits.max_listing_entries)
            .await
            .unwrap_or_default();
        for e in listing::prepare(&p.listing, entries, true) {
            let child = t.join(&e.name);
            let writable = self.can_write(&child, !e.meta.is_dir());
            let f = listing::facts(
                m,
                &self.mlst_enabled,
                &e.meta,
                MlsKind::Entry,
                &child.to_bytes(),
                writable,
            );
            push(f, &e.name, &mut body);
        }
        Ok((body, n, Some(t)))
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
        let r = path::resolve(
            &self.cwd,
            &self.root,
            given,
            &p.paths,
            p.limits.max_path_bytes,
        );
        if !r.shapes.is_empty() {
            self.path_anomaly(&r.shapes, given);
        }
        let fs = self.fs();
        let (Some(target), Some(fs)) = (r.path, fs) else {
            return self.reply(&p.transfer.not_found, &x).await;
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        let meta = match fs.stat(&target).await {
            Ok(m) => m,
            Err(_) => return self.reply(&p.transfer.not_found, &x).await,
        };
        if meta.is_dir() {
            let r = p
                .transfer
                .is_directory
                .clone()
                .unwrap_or_else(|| p.transfer.not_found.clone());
            return self.reply(&r, &x).await;
        }
        if !self.may(&meta, 4) || !self.may_reach(fs.as_ref(), &target).await {
            return self.reply(&p.transfer.not_found, &x).await;
        }
        let x = Extra {
            size: Some(meta.size),
            offset: Some(offset),
            ..x
        };
        let replies = p.transfer.retr.clone();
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
        let (mut w, mut pre) = self.start_watch();
        let ended = loop {
            if let Some(abort) = pre.take() {
                break abort;
            }
            let bytes = match fs.read(&target, pos, chunk).await {
                Ok(b) => b,
                Err(_) => break Ended::Broken,
            };
            if bytes.is_empty() {
                break Ended::Complete;
            }
            hasher.update(&bytes);
            read = read.saturating_add(bytes.len() as u64);
            pos = pos.saturating_add(bytes.len() as u64);
            let step = if convert {
                let out = lf_to_crlf(&bytes, &mut last_cr);
                self.write_watched(&mut data, &out, &mut w).await
            } else {
                self.write_watched(&mut data, &bytes, &mut w).await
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
        self.finish_transfer(data, ended, &replies, &x, w).await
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
            let r = path::resolve(
                &self.cwd,
                &self.root,
                given,
                &p.paths,
                p.limits.max_path_bytes,
            );
            if !r.shapes.is_empty() {
                self.path_anomaly(&r.shapes, given);
            }
            (r.path, given.to_vec())
        };
        let fs = self.fs();
        let (Some(mut target), Some(fs)) = (target, fs) else {
            return self.reply(&p.transfer.upload_denied, &x).await;
        };
        let mut name_raw = name_raw;
        if mode == WriteMode::Unique
            && let Some(n) = naming
        {
            // The first free name among `name`, `name` + suffix(1), … (`max_tries` in all).
            let base = target.name().map(<[u8]>::to_vec).unwrap_or_default();
            let parent = target.parent();
            let mut free = None;
            for i in 0..n.max_tries {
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
        let x = Extra {
            path: Some(&shown),
            offset: Some(offset),
            ..x
        };
        if !self.can_write(&target, true) {
            let r = p.replies.permission_denied.clone();
            return self.reply(&r, &x).await;
        }
        let now = self.now_unix();
        let mut fs_writer: Option<Box<dyn FileWriter>> =
            match fs.open_write(&target, mode, offset, now).await {
                Ok(w) => Some(w),
                // A store that cannot keep files still captures the upload for evidence.
                Err(FsError::ReadOnly | FsError::Unsupported | FsError::NoSpace) => None,
                Err(_) => return self.reply(&p.transfer.upload_denied, &x).await,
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
        let mut fs_ok = fs_writer.is_some();
        let (mut w, mut pre) = self.start_watch();
        let ended = loop {
            if let Some(abort) = pre.take() {
                break abort;
            }
            let n = match self.read_watched(&mut data, &mut buf, &mut w).await {
                Step::Done(0) => break Ended::Complete,
                Step::Done(n) => n,
                other => break step_end(other),
            };
            let chunk = buf.get(..n).unwrap_or(&[]);
            let kept = upload.write(chunk).await;
            if let Some(fw) = fs_writer.as_mut()
                && !kept.is_empty()
            {
                let res = if convert {
                    let out = crlf_to_lf(kept, &mut pending_cr);
                    fw.write(&out).await
                } else {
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
        };
        let mut stored_in_fs = false;
        if let Some(mut fw) = fs_writer.take() {
            let tail_ok = if pending_cr {
                fw.write(b"\r").await.is_ok()
            } else {
                true
            };
            stored_in_fs = fw.finish().await.is_ok() && tail_ok && fs_ok;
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
        self.finish_transfer(data, ended, &replies, &x, w).await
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
        Step::Shutdown => Ended::Shutdown,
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
