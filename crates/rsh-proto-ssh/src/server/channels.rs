//! Connection protocol (RFC 4254): channels, requests, flow control. Forwarding is captured
//! and refused or faked per persona; nothing is ever connected or bound.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use futures::future::{AbortHandle, Abortable};
use tokio::sync::mpsc;

use super::{Flow, Session, msg};
use crate::backend::{
    ChannelReader, ChannelWriter, Consumed, ExitStatus, Output, PtyRequest, SessionIo, SessionKind,
    SessionRequest, SessionSignal,
};
use crate::events::{AnomalyKind, DataStream, SshEvent};
use crate::persona::{CloseStep, ForwardReaction, Refusal, RequestReply, wildcard_match};
use crate::wire::{Reader, Writer};

/// What a channel is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChannelKind {
    Session,
    /// Accepted forwarding channel whose data is captured and discarded.
    ForwardSink {
        captured: usize,
    },
}

/// One open channel.
pub(crate) struct Channel {
    pub peer: u32,
    pub kind: ChannelKind,
    /// Bytes we may still send.
    pub remote_window: u64,
    pub remote_max_packet: u32,
    /// Bytes the client may still send.
    pub local_window: u64,
    pub consumed: Arc<Consumed>,
    pub consumed_acked: u64,
    pub stdin: Option<mpsc::UnboundedSender<Bytes>>,
    pub signals: Option<mpsc::Sender<SessionSignal>>,
    pub pty: Option<PtyRequest>,
    pub env: Vec<(String, String)>,
    pub started: bool,
    pub abort: Option<AbortHandle>,
    pub pending: VecDeque<(bool, Bytes)>,
    pub pending_bytes: usize,
    pub exit: Option<ExitStatus>,
    pub finished: bool,
    pub eof_sent: bool,
    pub close_sent: bool,
    pub close_received: bool,
}

impl Channel {
    pub(crate) fn abort_backend(&mut self) {
        if let Some(a) = self.abort.take() {
            a.abort();
        }
        self.stdin = None;
        self.signals = None;
    }
}

fn refusal_msg(peer: u32, r: &Refusal) -> Vec<u8> {
    let mut w = Writer::message(msg::CHANNEL_OPEN_FAILURE);
    w.u32(peer).u32(r.code).str(&r.description).str(&r.language);
    w.into_vec()
}

impl Session {
    pub(crate) async fn on_connection_message(&mut self, m: u8, payload: Vec<u8>) -> Flow {
        let mut r = Reader::new(&payload);
        let _ = r.u8();
        match m {
            msg::GLOBAL_REQUEST => self.on_global_request(r).await,
            msg::REQUEST_SUCCESS | msg::REQUEST_FAILURE => {
                self.keepalive_answered();
                Ok(())
            }
            msg::CHANNEL_OPEN => self.on_channel_open(r).await,
            msg::CHANNEL_OPEN_CONFIRMATION | msg::CHANNEL_OPEN_FAILURE => {
                self.violation(
                    AnomalyKind::UnexpectedMessage,
                    |v| &v.unexpected_message,
                    "open confirmation for a channel we never opened",
                )
                .await
            }
            _ => {
                let Ok(id) = r.u32() else {
                    return self.malformed("channel message").await;
                };
                if !self.channels.contains_key(&id) {
                    return self
                        .violation(
                            AnomalyKind::UnknownChannel,
                            |v| &v.unknown_channel,
                            format!("channel {id} (message {m})"),
                        )
                        .await;
                }
                match m {
                    msg::CHANNEL_WINDOW_ADJUST => self.on_window_adjust(id, r).await,
                    msg::CHANNEL_DATA => self.on_data(id, r, false).await,
                    msg::CHANNEL_EXTENDED_DATA => self.on_data(id, r, true).await,
                    msg::CHANNEL_EOF => {
                        if let Some(ch) = self.channels.get_mut(&id) {
                            ch.stdin = None;
                        }
                        Ok(())
                    }
                    msg::CHANNEL_CLOSE => self.on_close(id),
                    msg::CHANNEL_REQUEST => self.on_channel_request(id, r).await,
                    _ => {
                        // CHANNEL_SUCCESS / CHANNEL_FAILURE: answers to our keep-alives.
                        self.keepalive_answered();
                        Ok(())
                    }
                }
            }
        }
    }

    async fn malformed(&mut self, what: &str) -> Flow {
        self.violation(
            AnomalyKind::MalformedMessage,
            |v| &v.malformed_message,
            what.to_owned(),
        )
        .await
    }

    async fn on_global_request(&mut self, mut r: Reader<'_>) -> Flow {
        let (Ok(name), Ok(want_reply)) = (r.string_lossy(), r.bool()) else {
            return self.malformed("GLOBAL_REQUEST").await;
        };
        let data = r.rest().to_vec();
        self.emit(SshEvent::GlobalRequest {
            name: name.clone(),
            want_reply,
            data: data.clone(),
        });
        let mut reply = Writer::message(msg::REQUEST_FAILURE);
        match name.as_str() {
            "tcpip-forward" | "cancel-tcpip-forward" => {
                let mut d = Reader::new(&data);
                let address = d.string_lossy().unwrap_or_default();
                let port = d.u32().unwrap_or(0);
                let policy = self.persona.connection.tcpip_forward.clone();
                let accepted = policy.reply == RequestReply::Success;
                self.emit(SshEvent::RemoteForward {
                    request: name.clone(),
                    address,
                    port,
                    accepted,
                });
                if accepted {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                    if name == "tcpip-forward" && port == 0 {
                        let assigned = policy.assigned_port_range.map_or(0, |(lo, hi)| {
                            crate::rng::uniform(self.env.as_ref(), u64::from(lo), u64::from(hi))
                        });
                        reply.u32(u32::try_from(assigned).unwrap_or(0));
                    }
                }
            }
            "no-more-sessions@openssh.com" => {
                self.no_more_sessions = true;
            }
            other => {
                if self
                    .persona
                    .connection
                    .global_requests_success
                    .iter()
                    .any(|n| n == other)
                {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                }
            }
        }
        if want_reply {
            self.send(reply.into_vec())?;
        }
        Ok(())
    }

    async fn on_channel_open(&mut self, mut r: Reader<'_>) -> Flow {
        let (Ok(kind), Ok(peer), Ok(window), Ok(max_packet)) =
            (r.string_lossy(), r.u32(), r.u32(), r.u32())
        else {
            return self.malformed("CHANNEL_OPEN").await;
        };
        let c = self.persona.connection.clone();
        let open_count = u32::try_from(self.channels.len()).unwrap_or(u32::MAX);
        let mut event = SshEvent::ChannelOpen {
            channel_type: kind.clone(),
            client_channel: peer,
            server_channel: None,
            window,
            max_packet,
            refused: None,
        };
        let refuse = |s: &mut Self, refusal: &Refusal, mut event: SshEvent| -> Flow {
            if let SshEvent::ChannelOpen { refused, .. } = &mut event {
                *refused = Some(refusal.code);
            }
            s.emit(event);
            s.send(refusal_msg(peer, refusal))
        };
        if open_count >= c.max_channels
            || self.channels_total >= self.persona.limits.max_channels_total
            || (kind == "session" && self.no_more_sessions)
        {
            return refuse(self, &c.too_many_channels, event);
        }
        let channel_kind = match kind.as_str() {
            "session" => ChannelKind::Session,
            "direct-tcpip" => {
                let host = r.string_lossy().unwrap_or_default();
                let port = r.u32().unwrap_or(0);
                let originator = r.string_lossy().unwrap_or_default();
                let originator_port = r.u32().unwrap_or(0);
                let accepted = !matches!(c.direct_tcpip, ForwardReaction::Refuse { .. });
                self.emit(SshEvent::DirectTcpip {
                    host,
                    port,
                    originator,
                    originator_port,
                    accepted,
                });
                match &c.direct_tcpip {
                    ForwardReaction::Refuse { refusal } => return refuse(self, refusal, event),
                    _ => ChannelKind::ForwardSink { captured: 0 },
                }
            }
            _ => return refuse(self, &c.unknown_channel_type, event),
        };
        let id = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1);
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
        let close_at_once = matches!(channel_kind, ChannelKind::ForwardSink { .. })
            && c.direct_tcpip == ForwardReaction::AcceptAndClose;
        self.channels.insert(
            id,
            Channel {
                peer,
                kind: channel_kind,
                remote_window: u64::from(window),
                remote_max_packet: max_packet,
                local_window: u64::from(c.initial_window_size),
                consumed: Arc::new(Consumed::default()),
                consumed_acked: 0,
                stdin: None,
                signals: None,
                pty: None,
                env: Vec::new(),
                started: false,
                abort: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                exit: None,
                finished: false,
                eof_sent: false,
                close_sent: false,
                close_received: false,
            },
        );
        if let SshEvent::ChannelOpen { server_channel, .. } = &mut event {
            *server_channel = Some(id);
        }
        self.emit(event);
        let mut w = Writer::message(msg::CHANNEL_OPEN_CONFIRMATION);
        w.u32(peer)
            .u32(id)
            .u32(c.initial_window_size)
            .u32(c.max_packet_size);
        self.send(w.into_vec())?;
        if close_at_once {
            if let Some(ch) = self.channels.get_mut(&id) {
                ch.close_sent = true;
                ch.finished = true;
            }
            let mut w = Writer::message(msg::CHANNEL_CLOSE);
            w.u32(peer);
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    async fn on_window_adjust(&mut self, id: u32, mut r: Reader<'_>) -> Flow {
        let Ok(n) = r.u32() else {
            return self.malformed("WINDOW_ADJUST").await;
        };
        if let Some(ch) = self.channels.get_mut(&id) {
            ch.remote_window = ch
                .remote_window
                .saturating_add(u64::from(n))
                .min(u64::from(u32::MAX));
        }
        self.pump(id)?;
        self.try_finish(id)
    }

    async fn on_data(&mut self, id: u32, mut r: Reader<'_>, extended: bool) -> Flow {
        if extended && r.u32().is_err() {
            return self.malformed("EXTENDED_DATA").await;
        }
        let Ok(data) = r.string() else {
            return self.malformed("CHANNEL_DATA").await;
        };
        let len = data.len();
        let len64 = u64::try_from(len).unwrap_or(u64::MAX);
        let max_packet =
            usize::try_from(self.persona.connection.max_packet_size).unwrap_or(usize::MAX);
        let over = self
            .channels
            .get(&id)
            .is_some_and(|ch| len64 > ch.local_window || len > max_packet);
        if over {
            self.violation(
                AnomalyKind::WindowExceeded,
                |v| &v.window_exceeded,
                format!("{len} bytes on channel {id}"),
            )
            .await?;
            return Ok(());
        }
        let capture_limit = self.persona.limits.max_forward_capture;
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        ch.local_window = ch.local_window.saturating_sub(len64);
        let mut event = None;
        match &mut ch.kind {
            ChannelKind::Session if !extended && ch.started && ch.stdin.is_some() => {
                let bytes = Bytes::copy_from_slice(data);
                let delivered = ch.stdin.as_ref().is_some_and(|tx| tx.send(bytes).is_ok());
                if !delivered {
                    ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                }
                event = Some(SshEvent::ChannelData {
                    channel: id,
                    stream: DataStream::Stdin,
                    data: data.to_vec(),
                });
            }
            ChannelKind::Session => {
                // Nobody is reading: count it as consumed so the window keeps moving.
                ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                event = Some(SshEvent::ChannelData {
                    channel: id,
                    stream: DataStream::Stdin,
                    data: data.to_vec(),
                });
            }
            ChannelKind::ForwardSink { captured } => {
                ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                let room = capture_limit.saturating_sub(*captured);
                if room > 0 {
                    let take = room.min(len);
                    *captured = captured.saturating_add(take);
                    event = Some(SshEvent::ForwardData {
                        channel: id,
                        data: data.get(..take).unwrap_or(&[]).to_vec(),
                    });
                }
            }
        }
        if let Some(e) = event {
            self.emit(e);
        }
        self.send_window_adjusts()
    }

    fn on_close(&mut self, id: u32) -> Flow {
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        ch.close_received = true;
        ch.abort_backend();
        let peer = ch.peer;
        let reply = !ch.close_sent;
        self.channels.remove(&id);
        if reply {
            let mut w = Writer::message(msg::CHANNEL_CLOSE);
            w.u32(peer);
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    async fn on_channel_request(&mut self, id: u32, mut r: Reader<'_>) -> Flow {
        let (Ok(request), Ok(want_reply)) = (r.string_lossy(), r.bool()) else {
            return self.malformed("CHANNEL_REQUEST").await;
        };
        let session_policy = self.persona.connection.session.clone();
        let is_session = self
            .channels
            .get(&id)
            .is_some_and(|c| c.kind == ChannelKind::Session);
        let success = match request.as_str() {
            _ if !is_session => false,
            "pty-req" => {
                let (Ok(term), Ok(cols), Ok(rows), Ok(wpx), Ok(hpx), Ok(modes)) = (
                    r.string_lossy(),
                    r.u32(),
                    r.u32(),
                    r.u32(),
                    r.u32(),
                    r.string(),
                ) else {
                    return self.malformed("pty-req").await;
                };
                let pty = PtyRequest {
                    term,
                    cols,
                    rows,
                    width_px: wpx,
                    height_px: hpx,
                    modes: modes.to_vec(),
                };
                self.emit(SshEvent::PtyRequest {
                    channel: id,
                    term: pty.term.clone(),
                    cols,
                    rows,
                    width_px: wpx,
                    height_px: hpx,
                    modes: pty.modes.clone(),
                });
                let ok = session_policy.pty_req == RequestReply::Success;
                if ok && let Some(ch) = self.channels.get_mut(&id) {
                    ch.pty = Some(pty);
                }
                ok
            }
            "env" => {
                let (Ok(name), Ok(value)) = (r.string_lossy(), r.string_lossy()) else {
                    return self.malformed("env").await;
                };
                let limit = self.persona.limits.max_env_per_channel;
                let room = self.channels.get(&id).is_some_and(|c| c.env.len() < limit);
                let accepted = room
                    && session_policy
                        .env_accept
                        .iter()
                        .any(|p| wildcard_match(p, &name));
                self.emit(SshEvent::Env {
                    channel: id,
                    name: name.clone(),
                    value: value.clone(),
                    accepted,
                });
                if accepted && let Some(ch) = self.channels.get_mut(&id) {
                    ch.env.push((name, value));
                }
                accepted
            }
            "shell" => {
                self.emit(SshEvent::Shell { channel: id });
                self.start_session(id, SessionKind::Shell)
            }
            "exec" => {
                let Ok(command) = r.string() else {
                    return self.malformed("exec").await;
                };
                let text = String::from_utf8_lossy(command).into_owned();
                self.summary.commands.push(text.clone());
                self.emit(SshEvent::Exec {
                    channel: id,
                    command: command.to_vec(),
                    text,
                });
                self.start_session(
                    id,
                    SessionKind::Exec {
                        command: command.to_vec(),
                    },
                )
            }
            "subsystem" => {
                let Ok(name) = r.string_lossy() else {
                    return self.malformed("subsystem").await;
                };
                self.emit(SshEvent::Subsystem {
                    channel: id,
                    name: name.clone(),
                });
                self.start_session(id, SessionKind::Subsystem { name })
            }
            "window-change" => {
                let (Ok(cols), Ok(rows), Ok(wpx), Ok(hpx)) = (r.u32(), r.u32(), r.u32(), r.u32())
                else {
                    return self.malformed("window-change").await;
                };
                self.emit(SshEvent::WindowChange {
                    channel: id,
                    cols,
                    rows,
                });
                self.signal(
                    id,
                    SessionSignal::WindowChange {
                        cols,
                        rows,
                        width_px: wpx,
                        height_px: hpx,
                    },
                );
                true
            }
            "signal" => {
                let name = r.string_lossy().unwrap_or_default();
                self.emit(SshEvent::Signal {
                    channel: id,
                    name: name.clone(),
                });
                self.signal(id, SessionSignal::Signal { name });
                true
            }
            "break" => {
                let millis = r.u32().unwrap_or(0);
                self.signal(id, SessionSignal::Break { millis })
            }
            "x11-req" => session_policy.x11_req == RequestReply::Success,
            "auth-agent-req@openssh.com" => session_policy.agent_req == RequestReply::Success,
            _ => false,
        };
        self.emit(SshEvent::ChannelRequest {
            channel: id,
            request,
            want_reply,
            success,
        });
        if want_reply && let Some(ch) = self.channels.get(&id) {
            let mut w = Writer::message(if success {
                msg::CHANNEL_SUCCESS
            } else {
                msg::CHANNEL_FAILURE
            });
            w.u32(ch.peer);
            self.send(w.into_vec())?;
        }
        Ok(())
    }

    /// Forwards a signal to the backend; whether it was delivered.
    fn signal(&mut self, id: u32, s: SessionSignal) -> bool {
        self.channels
            .get(&id)
            .and_then(|c| c.signals.as_ref())
            .is_some_and(|tx| tx.try_send(s).is_ok())
    }

    /// Hands a session channel to the backend; whether it accepted.
    fn start_session(&mut self, id: u32, kind: SessionKind) -> bool {
        let Some((username, principal)) = self.auth.authenticated.clone() else {
            return false;
        };
        let Some(ch) = self.channels.get_mut(&id) else {
            return false;
        };
        if ch.started {
            return false;
        }
        let (stdin_tx, stdin_rx) = mpsc::unbounded_channel();
        let (sig_tx, sig_rx) = mpsc::channel(16);
        let io = SessionIo {
            stdin: ChannelReader::new(stdin_rx, Arc::clone(&ch.consumed), Arc::clone(&self.notify)),
            stdout: ChannelWriter::new(self.out_tx.clone(), id, false),
            stderr: ChannelWriter::new(self.out_tx.clone(), id, true),
            signals: sig_rx,
        };
        let request = SessionRequest {
            conn: self.conn.clone(),
            principal,
            username,
            channel: id,
            kind,
            pty: ch.pty.clone(),
            env: ch.env.clone(),
        };
        match self.handler.backend().start(request, io) {
            Ok(fut) => {
                let (handle, registration) = AbortHandle::new_pair();
                let fut = Abortable::new(fut, registration);
                self.backends
                    .push(Box::pin(async move { (id, fut.await.ok()) }));
                ch.started = true;
                ch.abort = Some(handle);
                ch.stdin = Some(stdin_tx);
                ch.signals = Some(sig_tx);
                true
            }
            Err(_) => false,
        }
    }

    /// Queues backend output and sends what the client's window allows.
    pub(crate) fn queue_output(&mut self, o: Output) -> Flow {
        let Some(ch) = self.channels.get_mut(&o.channel) else {
            return Ok(());
        };
        if ch.eof_sent || ch.close_sent || o.data.is_empty() {
            return Ok(());
        }
        ch.pending_bytes = ch.pending_bytes.saturating_add(o.data.len());
        ch.pending.push_back((o.stderr, o.data.clone()));
        self.emit(SshEvent::ChannelData {
            channel: o.channel,
            stream: if o.stderr {
                DataStream::Stderr
            } else {
                DataStream::Stdout
            },
            data: o.data.to_vec(),
        });
        self.pump(o.channel)
    }

    /// Sends pending output within the client's window and packet size.
    fn pump(&mut self, id: u32) -> Flow {
        let our_max = usize::try_from(self.persona.connection.max_packet_size).unwrap_or(32_768);
        let mut messages = Vec::new();
        if let Some(ch) = self.channels.get_mut(&id) {
            let chunk_max = usize::try_from(ch.remote_max_packet)
                .unwrap_or(usize::MAX)
                .min(our_max)
                .max(1);
            while ch.remote_window > 0 && !ch.close_sent {
                let Some((stderr, mut data)) = ch.pending.pop_front() else {
                    break;
                };
                let window = usize::try_from(ch.remote_window).unwrap_or(usize::MAX);
                let n = data.len().min(window).min(chunk_max);
                let head = data.split_to(n);
                if !data.is_empty() {
                    ch.pending.push_front((stderr, data));
                }
                ch.pending_bytes = ch.pending_bytes.saturating_sub(n);
                ch.remote_window = ch
                    .remote_window
                    .saturating_sub(u64::try_from(n).unwrap_or(0));
                let mut w = Writer::message(if stderr {
                    msg::CHANNEL_EXTENDED_DATA
                } else {
                    msg::CHANNEL_DATA
                });
                w.u32(ch.peer);
                if stderr {
                    w.u32(1);
                }
                w.string(&head);
                messages.push(w.into_vec());
            }
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }

    /// Sends WINDOW_ADJUST for channels whose consumption crossed the threshold.
    pub(crate) fn send_window_adjusts(&mut self) -> Flow {
        let c = &self.persona.connection;
        let threshold = if c.window_adjust_threshold == 0 {
            u64::from(c.initial_window_size / 2).max(1)
        } else {
            u64::from(c.window_adjust_threshold)
        };
        let mut messages = Vec::new();
        for ch in self.channels.values_mut() {
            if ch.close_sent {
                continue;
            }
            let consumed = ch.consumed.bytes.load(Ordering::Relaxed);
            let delta = consumed.saturating_sub(ch.consumed_acked);
            if delta >= threshold {
                let n = u32::try_from(delta).unwrap_or(u32::MAX);
                ch.consumed_acked = ch.consumed_acked.saturating_add(u64::from(n));
                ch.local_window = ch.local_window.saturating_add(u64::from(n));
                let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
                w.u32(ch.peer).u32(n);
                messages.push(w.into_vec());
            }
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }

    /// A backend future resolved (or was aborted).
    pub(crate) fn backend_finished(&mut self, id: u32, status: Option<ExitStatus>) -> Flow {
        // Output written just before returning may still be queued.
        while let Ok(o) = self.out_rx_try_recv() {
            self.queue_output(o)?;
        }
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let status = status.unwrap_or(ExitStatus::None);
        ch.exit = Some(status);
        self.try_finish(id)
    }

    /// Runs the persona's close sequence once all output has been sent.
    fn try_finish(&mut self, id: u32) -> Flow {
        let sequence = self.persona.connection.session.close_sequence.clone();
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        if ch.finished || !ch.pending.is_empty() {
            return Ok(());
        }
        let Some(status) = ch.exit.clone() else {
            return Ok(());
        };
        ch.finished = true;
        ch.stdin = None;
        ch.signals = None;
        let peer = ch.peer;
        let mut messages = Vec::new();
        for step in sequence {
            match step {
                CloseStep::ExitStatus => match &status {
                    ExitStatus::Code { code } => {
                        let mut w = Writer::message(msg::CHANNEL_REQUEST);
                        w.u32(peer).str("exit-status").bool(false).u32(*code);
                        messages.push(w.into_vec());
                    }
                    ExitStatus::Signal {
                        name,
                        core_dumped,
                        message,
                    } => {
                        let mut w = Writer::message(msg::CHANNEL_REQUEST);
                        w.u32(peer)
                            .str("exit-signal")
                            .bool(false)
                            .str(name)
                            .bool(*core_dumped)
                            .str(message)
                            .str("");
                        messages.push(w.into_vec());
                    }
                    ExitStatus::None => {}
                },
                CloseStep::Eof if !ch.eof_sent => {
                    ch.eof_sent = true;
                    let mut w = Writer::message(msg::CHANNEL_EOF);
                    w.u32(peer);
                    messages.push(w.into_vec());
                }
                CloseStep::Close if !ch.close_sent => {
                    ch.close_sent = true;
                    let mut w = Writer::message(msg::CHANNEL_CLOSE);
                    w.u32(peer);
                    messages.push(w.into_vec());
                }
                _ => {}
            }
        }
        let remove = ch.close_sent && ch.close_received;
        if remove {
            self.channels.remove(&id);
        }
        self.emit(SshEvent::SessionEnded {
            channel: id,
            status,
        });
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }
}
