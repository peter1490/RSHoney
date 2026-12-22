//! Connection protocol (RFC 4254): channels, requests, flow control. Forwarding is captured
//! and refused or faked per persona; nothing is ever connected or bound.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::BytesMut;
use futures::future::{AbortHandle, Abortable};
use rsh_base::{BoxFuture, BoxedIo};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::Duration;

use super::{Flow, Session, msg, pause};
use crate::backend::{
    ChannelReader, ChannelWriter, Consumed, ExitStatus, Output, PtyRequest, SessionIo, SessionKind,
    SessionRequest, SessionSignal,
};
use crate::events::{AnomalyKind, DataStream, SshEvent};
use crate::files::FileProtocol;
use crate::forward::{
    DirectTcpipRequest, ForwardDecision, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest,
};
use crate::pipe;
use crate::persona::{
    CloseStep, ForwardReaction, Refusal, RequestReply, ScpPersona, SftpPersona, wildcard_match,
};
use crate::transfer::FileService;
use crate::wire::{Reader, Writer};

/// Commands kept for the connection's summary, and bytes of them beyond which none is added
/// (every command is reported as an event all the same).
const MAX_SUMMARY_COMMANDS: usize = 1024;
const MAX_SUMMARY_BYTES: usize = 1 << 20;

/// Longest entry small writes are joined into while output waits for the client's window.
const PENDING_CHUNK: usize = 32 * 1024;

/// Queues output, joining it to the last entry of the same stream: a session writing a byte
/// at a time to a client that opens no window costs the bytes, not an entry for each.
fn append_pending(pending: &mut VecDeque<(bool, BytesMut)>, stderr: bool, data: &[u8]) {
    match pending.back_mut() {
        Some((e, last)) if *e == stderr && last.len() < PENDING_CHUNK => {
            last.extend_from_slice(data);
        }
        _ => pending.push_back((stderr, BytesMut::from(data))),
    }
}

/// A remote forward granted with a supply of connections from the caller.
pub(crate) struct RemoteListener {
    pub address: String,
    pub port: u32,
    pub rx: mpsc::Receiver<ForwardedConnection>,
}

/// A session the engine serves itself.
enum Internal {
    Sftp(SftpPersona, Arc<FileService>),
    Scp(
        ScpPersona,
        Arc<FileService>,
        Result<crate::scp::ScpCommand, crate::scp::Unserved>,
        Vec<u8>,
    ),
}

/// Relays a channel to a caller-supplied stream until the stream ends.
async fn relay(stream: BoxedIo, mut from_client: ChannelReader, mut to_client: ChannelWriter) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let upstream = async move {
        let _ = tokio::io::copy(&mut from_client, &mut wr).await;
        let _ = wr.shutdown().await;
    };
    let downstream = async move {
        let _ = tokio::io::copy(&mut rd, &mut to_client).await;
        let _ = to_client.shutdown().await;
    };
    tokio::pin!(upstream);
    tokio::pin!(downstream);
    let mut up_done = false;
    loop {
        tokio::select! {
            _ = &mut upstream, if !up_done => up_done = true,
            _ = &mut downstream => break,
        }
    }
}

/// Asks the caller's policy about a `direct-tcpip` channel, within `ms`.
async fn ask_direct(
    policy: Arc<dyn crate::forward::ForwardPolicy>,
    request: DirectTcpipRequest,
    ms: u64,
) -> ForwardDecision {
    tokio::time::timeout(Duration::from_millis(ms), policy.direct_tcpip(&request))
        .await
        .unwrap_or(ForwardDecision::Persona)
}

/// Asks the caller's policy about a `tcpip-forward` request, within `ms`.
async fn ask_remote(
    policy: Arc<dyn crate::forward::ForwardPolicy>,
    request: RemoteForwardRequest,
    ms: u64,
) -> RemoteForwardDecision {
    tokio::time::timeout(Duration::from_millis(ms), policy.tcpip_forward(&request))
        .await
        .unwrap_or(RemoteForwardDecision::Persona)
}

/// The next connection on any listener: `(listener index, connection or end of supply)`.
pub(crate) async fn next_forwarded(
    listeners: &mut [RemoteListener],
) -> (usize, Option<ForwardedConnection>) {
    std::future::poll_fn(|cx| {
        for (i, l) in listeners.iter_mut().enumerate() {
            if let std::task::Poll::Ready(c) = l.rx.poll_recv(cx) {
                return std::task::Poll::Ready((i, c));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// What a channel is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChannelKind {
    Session,
    /// Accepted forwarding channel whose data is captured and discarded.
    ForwardSink {
        captured: usize,
    },
    /// Forwarding channel relayed to a caller-supplied stream (`direct-tcpip` handed over,
    /// or a `forwarded-tcpip` channel the engine opened).
    Relay {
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
    pub stdin: Option<pipe::Sender>,
    pub signals: Option<mpsc::Sender<SessionSignal>>,
    pub pty: Option<PtyRequest>,
    pub env: Vec<(String, String)>,
    pub started: bool,
    /// Whether `subsystem` started it.
    pub subsystem: bool,
    pub abort: Option<AbortHandle>,
    /// Output waiting for the client's window: `(standard error, bytes)`, small writes
    /// joined (see [`append_pending`]).
    pub pending: VecDeque<(bool, BytesMut)>,
    pub pending_bytes: usize,
    pub exit: Option<ExitStatus>,
    pub finished: bool,
    pub eof_sent: bool,
    pub close_sent: bool,
    pub close_received: bool,
    /// The client sent CHANNEL_EOF.
    pub client_eof: bool,
    /// Time from the session's start to the client's CHANNEL_EOF, when it came after it.
    pub client_eof_after: Option<Duration>,
    /// When the backend (or the engine's own service) was started.
    pub started_at: Option<tokio::time::Instant>,
    /// A `forwarded-tcpip` channel we opened, waiting for the client's confirmation.
    pub awaiting_confirmation: Option<PendingOpen>,
}

/// A `forwarded-tcpip` channel the engine opened and the client has not answered yet.
pub(crate) struct PendingOpen {
    /// The stream to relay once confirmed.
    pub stream: BoxedIo,
    /// Forward address and port it arrived at.
    pub address: String,
    pub port: u32,
}

const ORIGINAL_COMMAND: &str = "SSH_ORIGINAL_COMMAND";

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
                let id = r.u32().ok();
                let pending = id.is_some_and(|id| {
                    self.channels
                        .get(&id)
                        .is_some_and(|c| c.awaiting_confirmation.is_some())
                });
                match id {
                    Some(id) if pending => self.on_open_answer(id, m, r),
                    _ => {
                        self.violation(
                            AnomalyKind::UnexpectedMessage,
                            |v| &v.unexpected_message,
                            "open confirmation for a channel we never opened",
                        )
                        .await
                    }
                }
            }
            _ => {
                let Ok(id) = r.u32() else {
                    return self.malformed("channel message").await;
                };
                if !self.channels.contains_key(&id) {
                    let v = &self.persona.violations;
                    let reaction = v
                        .unknown_channel_by_message
                        .get(&m)
                        .unwrap_or(&v.unknown_channel)
                        .clone();
                    self.current_channel = Some(id);
                    return self
                        .react(
                            AnomalyKind::UnknownChannel,
                            reaction,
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
                            ch.client_eof = true;
                            ch.client_eof_after = ch.started_at.map(|t| t.elapsed());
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
        let (Ok(name), Ok(want_reply)) = (r.string(), r.bool()) else {
            return self.malformed("GLOBAL_REQUEST").await;
        };
        let mut bad_nul = false;
        let name = self.c_string("a request name", name, &mut bad_nul);
        let name = String::from_utf8_lossy(name).into_owned();
        let data = r.rest().to_vec();
        self.emit(SshEvent::GlobalRequest {
            name: name.clone(),
            want_reply,
            data: data.clone(),
        });
        self.no_embedded_nul(bad_nul, "GLOBAL_REQUEST").await?;
        let mut reply = Writer::message(msg::REQUEST_FAILURE);
        let prove = self
            .persona
            .connection
            .hostkeys_announcement
            .as_ref()
            .and_then(|a| a.prove_request.clone());
        match name.as_str() {
            _ if prove.as_deref() == Some(name.as_str()) => {
                if let Some(proofs) = self.prove_host_keys(&name, &data) {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                    for sig in proofs {
                        reply.string(&sig);
                    }
                }
            }
            "tcpip-forward" | "cancel-tcpip-forward" => {
                let mut d = Reader::new(&data);
                let address = d.string().unwrap_or_default();
                let address = self.c_string("the forward address", address, &mut bad_nul);
                let address = String::from_utf8_lossy(address).into_owned();
                let port = d.u32().unwrap_or(0);
                self.no_embedded_nul(bad_nul, "GLOBAL_REQUEST").await?;
                let policy = self.persona.connection.tcpip_forward.clone();
                let cancel = name == "cancel-tcpip-forward";
                let granted = self
                    .forwards
                    .iter()
                    .position(|(a, p)| *a == address && *p == port);
                // What was granted, by the persona or the caller's policy, can be given up.
                let persona_accepts =
                    if cancel && (granted.is_some() || policy.cancel_requires_forward) {
                        granted.is_some()
                    } else {
                        policy.reply == RequestReply::Success
                            && (cancel || port == 0 || port >= u32::from(policy.refuse_ports_below))
                    };
                let permitted = self.auth.permits.is_none_or(|p| p.port_forwarding);
                let decision = match (
                    cancel,
                    self.handler.forward_policy().filter(|_| permitted),
                    &self.auth.authenticated,
                ) {
                    _ if !permitted => RemoteForwardDecision::Refuse,
                    (false, Some(p), Some((username, principal))) => {
                        let request = RemoteForwardRequest {
                            conn: self.conn.clone(),
                            username: username.clone(),
                            principal: principal.clone(),
                            address: address.clone(),
                            port,
                        };
                        ask_remote(p, request, self.persona.limits.forward_decision_ms).await
                    }
                    _ => RemoteForwardDecision::Persona,
                };
                let (accepted, bound_port, supply) = match decision {
                    RemoteForwardDecision::Persona => (persona_accepts, None, None),
                    RemoteForwardDecision::Refuse => (false, None, None),
                    RemoteForwardDecision::Accept {
                        bound_port,
                        connections,
                    } => (true, bound_port, Some(connections)),
                };
                self.emit(SshEvent::RemoteForward {
                    request: name.clone(),
                    address: address.clone(),
                    port,
                    accepted,
                });
                if accepted {
                    reply = Writer::message(msg::REQUEST_SUCCESS);
                    if cancel {
                        if let Some(i) = granted {
                            self.forwards.remove(i);
                        }
                        self.listeners
                            .retain(|l| !(l.address == address && l.port == port));
                        if let Some(p) = self.handler.forward_policy() {
                            p.cancel_tcpip_forward(&self.conn, &address, port);
                        }
                    } else {
                        let mut bound = port;
                        if port == 0 {
                            let assigned = bound_port.map(u64::from).unwrap_or_else(|| {
                                policy.assigned_port_range.map_or(0, |(lo, hi)| {
                                    crate::rng::uniform(
                                        self.env.as_ref(),
                                        u64::from(lo),
                                        u64::from(hi),
                                    )
                                })
                            });
                            bound = u32::try_from(assigned).unwrap_or(0);
                            reply.u32(bound);
                        }
                        if self.forwards.len() < 64 {
                            self.forwards.push((address.clone(), bound));
                        }
                        if let Some(rx) = supply
                            && self.listeners.len() < 64
                        {
                            self.listeners.push(RemoteListener {
                                address,
                                port: bound,
                                rx,
                            });
                        }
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
            (r.string(), r.u32(), r.u32(), r.u32())
        else {
            return self.malformed("CHANNEL_OPEN").await;
        };
        let mut bad_nul = false;
        let kind = self.c_string("the channel type", kind, &mut bad_nul);
        let kind = String::from_utf8_lossy(kind).into_owned();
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
        if kind == "session"
            && self.no_more_sessions
            && let Some(reaction) = c.session_after_no_more_sessions.clone()
        {
            self.emit(event);
            return self
                .react(
                    AnomalyKind::UnexpectedMessage,
                    reaction,
                    "session after no-more-sessions".into(),
                )
                .await;
        }
        if open_count >= c.max_channels
            || self.channels_total >= self.persona.limits.max_channels_total
            || (kind == "session" && self.no_more_sessions)
        {
            return refuse(self, &c.too_many_channels, event);
        }
        if bad_nul {
            self.emit(event.clone());
            self.no_embedded_nul(bad_nul, "CHANNEL_OPEN").await?;
        }
        let mut close_at_once = false;
        let mut relay_stream: Option<BoxedIo> = None;
        let channel_kind = match kind.as_str() {
            "session" => ChannelKind::Session,
            "direct-tcpip" => {
                let host = r.string().unwrap_or_default();
                let port = r.u32().unwrap_or(0);
                let originator = r.string().unwrap_or_default();
                let originator_port = r.u32().unwrap_or(0);
                let host = self.c_string("the host name", host, &mut bad_nul);
                let host = String::from_utf8_lossy(host).into_owned();
                let originator = self.c_string("the originator", originator, &mut bad_nul);
                let originator = String::from_utf8_lossy(originator).into_owned();
                if bad_nul {
                    self.emit(SshEvent::DirectTcpip {
                        host: host.clone(),
                        port,
                        originator: originator.clone(),
                        originator_port,
                        accepted: false,
                    });
                    self.no_embedded_nul(bad_nul, "CHANNEL_OPEN").await?;
                }
                // Without `permit-port-forwarding` nobody is asked.
                let forbidden = self.auth.permits.is_some_and(|p| !p.port_forwarding);
                let permissions = &self.persona.auth.publickey.certificates.permissions;
                let forbidden = permissions.as_ref().filter(|_| forbidden);
                if let Some(p) = forbidden {
                    self.emit(SshEvent::DirectTcpip {
                        host,
                        port,
                        originator,
                        originator_port,
                        accepted: false,
                    });
                    let refusal = p.forwarding_refusal.clone();
                    return refuse(self, &refusal, event);
                }
                // A port no address has: the reference refuses before anything else.
                if port > u32::from(u16::MAX)
                    && let Some(names) = &c.direct_tcpip_names
                {
                    self.emit(SshEvent::DirectTcpip {
                        host,
                        port,
                        originator,
                        originator_port,
                        accepted: false,
                    });
                    return refuse(self, &names.bad_port, event);
                }
                let decision = match (self.handler.forward_policy(), &self.auth.authenticated) {
                    (Some(p), Some((username, principal))) => {
                        let request = DirectTcpipRequest {
                            conn: self.conn.clone(),
                            username: username.clone(),
                            principal: principal.clone(),
                            host: host.clone(),
                            port,
                            originator: originator.clone(),
                            originator_port,
                        };
                        ask_direct(p, request, self.persona.limits.forward_decision_ms).await
                    }
                    _ => ForwardDecision::Persona,
                };
                // Left to the persona, a host that does not resolve is refused for that.
                let unresolved = match (&decision, &c.direct_tcpip_names) {
                    (ForwardDecision::Persona, Some(names)) => names.refusal(&host),
                    _ => None,
                };
                if let Some(refusal) = unresolved {
                    self.emit(SshEvent::DirectTcpip {
                        host,
                        port,
                        originator,
                        originator_port,
                        accepted: false,
                    });
                    return refuse(self, refusal, event);
                }
                let decision = match decision {
                    ForwardDecision::Persona => match &c.direct_tcpip {
                        ForwardReaction::Refuse { refusal } => ForwardDecision::Refuse {
                            code: refusal.code,
                            description: refusal.description.clone(),
                        },
                        ForwardReaction::AcceptAndDiscard => ForwardDecision::AcceptAndDiscard,
                        ForwardReaction::AcceptAndClose => ForwardDecision::AcceptAndClose,
                    },
                    other => other,
                };
                self.emit(SshEvent::DirectTcpip {
                    host,
                    port,
                    originator,
                    originator_port,
                    accepted: !matches!(decision, ForwardDecision::Refuse { .. }),
                });
                match decision {
                    ForwardDecision::Refuse { code, description } => {
                        let language = match &c.direct_tcpip {
                            ForwardReaction::Refuse { refusal } if refusal.code == code => {
                                refusal.language.clone()
                            }
                            _ => String::new(),
                        };
                        let refusal = Refusal {
                            code,
                            description,
                            language,
                        };
                        return refuse(self, &refusal, event);
                    }
                    ForwardDecision::Stream(io) => {
                        relay_stream = Some(io);
                        ChannelKind::Relay { captured: 0 }
                    }
                    ForwardDecision::AcceptAndClose => {
                        close_at_once = true;
                        ChannelKind::ForwardSink { captured: 0 }
                    }
                    ForwardDecision::AcceptAndDiscard | ForwardDecision::Persona => {
                        ChannelKind::ForwardSink { captured: 0 }
                    }
                }
            }
            _ => return refuse(self, &c.unknown_channel_type, event),
        };
        let id = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1);
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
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
                subsystem: false,
                abort: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                exit: None,
                finished: false,
                eof_sent: false,
                close_sent: false,
                close_received: false,
                client_eof: false,
                client_eof_after: None,
                started_at: None,
                awaiting_confirmation: None,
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
        if let Some(stream) = relay_stream {
            self.start_relay(id, stream);
        }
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
            // Costs the client no window: it must not take up room in a queue either.
            _ if len == 0 => {}
            ChannelKind::Session if !extended && ch.started && ch.stdin.is_some() => {
                let delivered = ch.stdin.as_ref().is_some_and(|tx| tx.send(data));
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
            ChannelKind::Relay { captured } => {
                let delivered = ch.stdin.as_ref().is_some_and(|tx| tx.send(data));
                if !delivered {
                    ch.consumed.bytes.fetch_add(len64, Ordering::Relaxed);
                }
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
        let (Ok(request), Ok(want_reply)) = (r.string(), r.bool()) else {
            return self.malformed("CHANNEL_REQUEST").await;
        };
        let mut bad_nul = false;
        let request = self.c_string("a request name", request, &mut bad_nul);
        let request = String::from_utf8_lossy(request).into_owned();
        if bad_nul {
            self.emit(SshEvent::ChannelRequest {
                channel: id,
                request: request.clone(),
                want_reply,
                success: false,
            });
            self.no_embedded_nul(bad_nul, "CHANNEL_REQUEST").await?;
        }
        let session_policy = self.persona.connection.session.clone();
        let channel = self.channels.get(&id);
        let is_session = channel.is_some_and(|c| c.kind == ChannelKind::Session);
        let running = channel.is_some_and(|c| c.started);
        let has_pty = channel.is_some_and(|c| c.pty.is_some());
        // A request that only a channel without its program takes.
        let late = running && session_policy.refuse_after_start.contains(&request);
        let success = match request.as_str() {
            _ if !is_session => false,
            "pty-req" => {
                let (Ok(term), Ok(cols), Ok(rows), Ok(wpx), Ok(hpx), Ok(modes)) = (
                    r.string(),
                    r.u32(),
                    r.u32(),
                    r.u32(),
                    r.u32(),
                    r.string(),
                ) else {
                    return self.malformed("pty-req").await;
                };
                let term = self.c_string("the terminal type", term, &mut bad_nul);
                let term = String::from_utf8_lossy(term).into_owned();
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
                self.no_embedded_nul(bad_nul, "pty-req").await?;
                if has_pty
                    && !late
                    && let Some(reaction) = session_policy.second_pty.clone()
                {
                    self.react(
                        AnomalyKind::UnexpectedMessage,
                        reaction,
                        format!("second pty-req on channel {id}"),
                    )
                    .await?;
                }
                let ok = !late
                    && session_policy.pty_req == RequestReply::Success
                    && self.auth.permits.is_none_or(|p| p.pty);
                if ok && let Some(ch) = self.channels.get_mut(&id) {
                    ch.pty = Some(pty);
                }
                ok
            }
            "env" => {
                let (Ok(name), Ok(value)) = (r.string(), r.string()) else {
                    return self.malformed("env").await;
                };
                let name = self.c_string("a variable name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                let value = self.c_string("a variable value", value, &mut bad_nul);
                let value = String::from_utf8_lossy(value).into_owned();
                let limit = self.persona.limits.max_env_per_channel;
                let budget = self.persona.limits.max_env_bytes_per_channel;
                let size = name.len().saturating_add(value.len());
                let room = self.channels.get(&id).is_some_and(|c| {
                    let held = c.env.iter().map(|(n, v)| n.len().saturating_add(v.len()));
                    c.env.len() < limit && held.fold(size, usize::saturating_add) <= budget
                });
                let accepted = !late
                    && room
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
                self.no_embedded_nul(bad_nul, "env").await?;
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
                let command = self.c_string("the command", command, &mut bad_nul);
                let text = String::from_utf8_lossy(command).into_owned();
                let held = self.summary.commands.iter().map(String::len);
                if self.summary.commands.len() < MAX_SUMMARY_COMMANDS
                    && held.sum::<usize>() < MAX_SUMMARY_BYTES
                {
                    self.summary.commands.push(text.clone());
                }
                self.emit(SshEvent::Exec {
                    channel: id,
                    command: command.to_vec(),
                    text,
                });
                self.no_embedded_nul(bad_nul, "exec").await?;
                self.start_session(
                    id,
                    SessionKind::Exec {
                        command: command.to_vec(),
                    },
                )
            }
            "subsystem" => {
                let Ok(name) = r.string() else {
                    return self.malformed("subsystem").await;
                };
                let name = self.c_string("the subsystem name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                self.emit(SshEvent::Subsystem {
                    channel: id,
                    name: name.clone(),
                });
                self.no_embedded_nul(bad_nul, "subsystem").await?;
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
                let name = r.string().unwrap_or_default();
                let name = self.c_string("the signal name", name, &mut bad_nul);
                let name = String::from_utf8_lossy(name).into_owned();
                self.emit(SshEvent::Signal {
                    channel: id,
                    name: name.clone(),
                });
                self.no_embedded_nul(bad_nul, "signal").await?;
                let names = &session_policy.signal_names;
                let taken = names.is_empty() || (running && names.contains(&name));
                if taken {
                    self.signal(id, SessionSignal::Signal { name });
                }
                taken && !late
            }
            "break" => {
                let millis = r.u32().unwrap_or(0);
                let taken = !late && (!session_policy.break_needs_pty || (running && has_pty));
                taken && self.signal(id, SessionSignal::Break { millis })
            }
            "x11-req" => {
                let permitted = self.auth.permits.is_none_or(|p| p.x11_forwarding);
                let ok = !late && permitted && session_policy.x11_req == RequestReply::Success;
                let policy = &self.persona.auth.publickey.certificates.permissions;
                let text = if permitted {
                    session_policy.x11_refusal_debug.as_ref()
                } else {
                    policy.as_ref().and_then(|p| p.x11_refusal_debug.as_ref())
                };
                if !ok && !late && let Some(text) = text {
                    let mut w = Writer::message(msg::DEBUG);
                    w.bool(false).str(text).str("");
                    self.send(w.into_vec())?;
                }
                ok
            }
            "auth-agent-req@openssh.com" => {
                let ok = !late
                    && !(session_policy.agent_once && self.auth.agent_granted)
                    && session_policy.agent_req == RequestReply::Success
                    && self.auth.permits.is_none_or(|p| p.agent_forwarding);
                self.auth.agent_granted |= ok;
                ok
            }
            _ => false,
        };
        let starts = matches!(request.as_str(), "shell" | "exec" | "subsystem");
        if success && starts {
            pause(self.pick_duration(session_policy.start_delay)).await;
        }
        self.emit(SshEvent::ChannelRequest {
            channel: id,
            request,
            want_reply,
            success,
        });
        if success
            && starts
            && let Some(extra) = session_policy.window_on_start
            && let Some(ch) = self.channels.get_mut(&id)
        {
            ch.local_window = ch.local_window.saturating_add(u64::from(extra));
            let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
            w.u32(ch.peer).u32(extra);
            self.send(w.into_vec())?;
        }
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

    /// The engine's own SFTP or SCP service for this request, when the persona and the
    /// handler provide one.
    fn internal_service(
        &self,
        id: u32,
        kind: &SessionKind,
        username: &str,
        principal: &str,
    ) -> Option<Internal> {
        let service = |protocol: FileProtocol, timeout_ms: u64| -> Option<Arc<FileService>> {
            let fs = self.handler.file_system()?;
            Some(Arc::new(FileService {
                fs,
                sink: self.handler.file_sink(),
                handler: Arc::clone(&self.handler),
                ctx: crate::files::FileContext {
                    conn: self.conn.clone(),
                    username: username.to_owned(),
                    principal: principal.to_owned(),
                    channel: id,
                    protocol,
                },
                env: Arc::clone(&self.env),
                timeout: Duration::from_millis(timeout_ms),
                uploads: self.uploads.clone(),
            }))
        };
        match kind {
            SessionKind::Subsystem { name } => {
                let p = self.persona.sftp.as_ref()?;
                if !p.subsystems.iter().any(|s| s == name) {
                    return None;
                }
                let svc = service(FileProtocol::Sftp, p.limits.fs_timeout_ms)?;
                Some(Internal::Sftp(p.clone(), svc))
            }
            SessionKind::Exec { command } => {
                let p = self.persona.scp.as_ref()?;
                let parsed = crate::scp::parse_command(command, p)?;
                let svc = service(FileProtocol::Scp, p.limits.timeout_ms)?;
                Some(Internal::Scp(p.clone(), svc, parsed, command.clone()))
            }
            SessionKind::Shell => None,
        }
    }

    /// What runs when a certificate forces a command, and the command the client asked
    /// for, as sshd puts it in `SSH_ORIGINAL_COMMAND`.
    fn apply_forced_command(&self, kind: SessionKind) -> (SessionKind, Option<String>) {
        let Some(forced) = self.auth.forced_command.as_ref() else {
            return (kind, None);
        };
        let internal_sftp = forced
            .strip_prefix(b"internal-sftp")
            .is_some_and(|rest| matches!(rest.first(), None | Some(b' ' | b'\t')));
        let original = match &kind {
            SessionKind::Exec { command } => Some(String::from_utf8_lossy(command).into_owned()),
            SessionKind::Shell => None,
            SessionKind::Subsystem { name } => {
                let sftp = self.persona.sftp.as_ref();
                let ours = sftp.is_some_and(|p| p.subsystems.iter().any(|s| s == name));
                // An unknown subsystem stays unknown; `internal-sftp` is what was asked.
                if !ours || internal_sftp {
                    return (kind, None);
                }
                None
            }
        };
        let command = forced.clone();
        (SessionKind::Exec { command }, original)
    }

    /// Hands a session channel to the engine's own file service or to the backend; whether
    /// it was accepted.
    fn start_session(&mut self, id: u32, kind: SessionKind) -> bool {
        let Some((username, principal)) = self.auth.authenticated.clone() else {
            return false;
        };
        let delay = self.pick_duration(self.persona.connection.session.backend_delay);
        if self.channels.get(&id).is_none_or(|c| c.started) {
            return false;
        }
        let (kind, original) = self.apply_forced_command(kind);
        let is_subsystem = matches!(kind, SessionKind::Subsystem { .. });
        let internal = self.internal_service(id, &kind, &username, &principal);
        let Some(ch) = self.channels.get_mut(&id) else {
            return false;
        };
        let (stdin_tx, stdin_rx) = pipe::queue();
        let (sig_tx, sig_rx) = mpsc::channel(16);
        let io = SessionIo {
            stdin: ChannelReader::new(stdin_rx, Arc::clone(&ch.consumed), Arc::clone(&self.notify)),
            stdout: ChannelWriter::new(self.out_tx.clone(), id, false),
            stderr: ChannelWriter::new(self.out_tx.clone(), id, true),
            signals: sig_rx,
            uploads: self.uploads.clone(),
        };
        let started: Result<BoxFuture<'static, ExitStatus>, crate::backend::BackendRefusal> =
            match internal {
                Some(Internal::Sftp(persona, svc)) => {
                    Ok(Box::pin(crate::sftp::serve(persona, svc, io)))
                }
                Some(Internal::Scp(persona, svc, cmd, raw)) => Ok(Box::pin(async move {
                    crate::scp::serve(persona, svc, cmd, &raw, io).await
                })),
                None => {
                    let mut env = ch.env.clone();
                    if self.auth.forced_command.is_some() {
                        env.retain(|(name, _)| name != ORIGINAL_COMMAND);
                        env.extend(original.map(|c| (ORIGINAL_COMMAND.to_owned(), c)));
                    }
                    let request = SessionRequest {
                        conn: self.conn.clone(),
                        principal,
                        username,
                        channel: id,
                        kind,
                        pty: ch.pty.clone(),
                        env,
                    };
                    self.handler.backend().start(request, io)
                }
            };
        match started {
            Ok(fut) => {
                let (handle, registration) = AbortHandle::new_pair();
                let fut = Abortable::new(fut, registration);
                self.backends.push(Box::pin(async move {
                    pause(delay).await;
                    (id, fut.await.ok())
                }));
                ch.started = true;
                ch.subsystem = is_subsystem;
                ch.started_at = Some(tokio::time::Instant::now());
                ch.abort = Some(handle);
                ch.stdin = Some(stdin_tx);
                ch.signals = Some(sig_tx);
                true
            }
            Err(_) => false,
        }
    }

    /// Starts relaying a forwarding channel to a caller-supplied stream.
    fn start_relay(&mut self, id: u32, stream: BoxedIo) {
        let Some(ch) = self.channels.get_mut(&id) else {
            return;
        };
        let (stdin_tx, stdin_rx) = pipe::queue();
        let from_client =
            ChannelReader::new(stdin_rx, Arc::clone(&ch.consumed), Arc::clone(&self.notify));
        let to_client = ChannelWriter::new(self.out_tx.clone(), id, false);
        let (handle, registration) = AbortHandle::new_pair();
        let fut = Abortable::new(relay(stream, from_client, to_client), registration);
        self.backends.push(Box::pin(async move {
            let _ = fut.await;
            (id, Some(ExitStatus::None))
        }));
        ch.started = true;
        ch.abort = Some(handle);
        ch.stdin = Some(stdin_tx);
    }

    /// A connection arrived at a granted remote forward: open a `forwarded-tcpip` channel to
    /// the client; the relay starts when the client confirms it.
    pub(crate) fn open_forwarded(&mut self, listener: usize, conn: ForwardedConnection) -> Flow {
        let Some(l) = self.listeners.get(listener) else {
            return Ok(());
        };
        let (address, port) = (l.address.clone(), l.port);
        let c = &self.persona.connection;
        let open = u32::try_from(self.channels.len()).unwrap_or(u32::MAX);
        if open >= c.max_channels || self.channels_total >= self.persona.limits.max_channels_total {
            return Ok(());
        }
        let (window, max_packet) = (c.initial_window_size, c.max_packet_size);
        let id = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1);
        self.channels_total = self.channels_total.saturating_add(1);
        self.summary.channels_opened = self.channels_total;
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("forwarded-tcpip")
            .u32(id)
            .u32(window)
            .u32(max_packet)
            .str(&address)
            .u32(port)
            .str(&conn.originator)
            .u32(conn.originator_port);
        self.channels.insert(
            id,
            Channel {
                peer: 0,
                kind: ChannelKind::Relay { captured: 0 },
                remote_window: 0,
                remote_max_packet: 0,
                local_window: u64::from(window),
                consumed: Arc::new(Consumed::default()),
                consumed_acked: 0,
                stdin: None,
                signals: None,
                pty: None,
                env: Vec::new(),
                started: false,
                subsystem: false,
                abort: None,
                pending: VecDeque::new(),
                pending_bytes: 0,
                exit: None,
                finished: false,
                eof_sent: false,
                close_sent: false,
                close_received: false,
                client_eof: false,
                client_eof_after: None,
                started_at: None,
                awaiting_confirmation: Some(PendingOpen {
                    stream: conn.stream,
                    address,
                    port,
                }),
            },
        );
        self.send(w.into_vec())
    }

    /// The client's answer to a `forwarded-tcpip` channel we opened.
    fn on_open_answer(&mut self, id: u32, m: u8, mut r: Reader<'_>) -> Flow {
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        let pending = ch.awaiting_confirmation.take();
        let confirmed = m == msg::CHANNEL_OPEN_CONFIRMATION;
        let parsed = if confirmed {
            match (r.u32(), r.u32(), r.u32()) {
                (Ok(peer), Ok(window), Ok(max_packet)) => Some((peer, window, max_packet)),
                _ => None,
            }
        } else {
            None
        };
        let (address, port) = pending
            .as_ref()
            .map(|p| (p.address.clone(), p.port))
            .unwrap_or_default();
        self.emit(SshEvent::RemoteForward {
            request: "forwarded-tcpip".into(),
            address,
            port,
            accepted: parsed.is_some(),
        });
        match (parsed, pending) {
            (Some((peer, window, max_packet)), Some(PendingOpen { stream, .. })) => {
                if let Some(ch) = self.channels.get_mut(&id) {
                    ch.peer = peer;
                    ch.remote_window = u64::from(window);
                    ch.remote_max_packet = max_packet;
                }
                self.start_relay(id, stream);
                Ok(())
            }
            _ => {
                self.channels.remove(&id);
                Ok(())
            }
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
        append_pending(&mut ch.pending, o.stderr, &o.data);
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
                let head = data.split_to(n).freeze();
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

    /// Signatures for `hostkeys-prove-00@openssh.com`: one per requested key, over
    /// `string(request) || string(session_id) || string(key)`. `None` (failure) when a key is
    /// not ours or cannot sign.
    fn prove_host_keys(&self, request: &str, data: &[u8]) -> Option<Vec<Vec<u8>>> {
        let session_id = self.session_id.clone()?;
        let announcement = self.persona.connection.hostkeys_announcement.as_ref()?;
        let rsa_alg = announcement
            .rsa_proof_preference
            .iter()
            .find(|a| self.client_host_key_algorithms.contains(a))
            .unwrap_or(&announcement.rsa_proof_fallback)
            .clone();
        let negotiated = self
            .summary
            .negotiated
            .as_ref()
            .map(|n| n.host_key.clone())
            .unwrap_or_default();
        let mut r = Reader::new(data);
        let mut out = Vec::new();
        while !r.is_empty() {
            if out.len() >= 16 {
                return None;
            }
            let blob = r.string().ok()?;
            let key = self
                .handler
                .host_keys()
                .keys()
                .iter()
                .find(|k| k.public_blob() == blob)?;
            let alg = match key.key_type() {
                "ssh-rsa" if negotiated.starts_with("rsa-sha2-") => negotiated.as_str(),
                "ssh-rsa" => rsa_alg.as_str(),
                t => t,
            };
            let mut signed = Writer::new();
            signed.str(request).string(&session_id).string(blob);
            out.push(key.sign(alg, signed.as_slice(), self.env.as_ref()).ok()?);
        }
        Some(out)
    }

    /// Sends WINDOW_ADJUST for channels whose consumption crossed the threshold.
    pub(crate) fn send_window_adjusts(&mut self) -> Flow {
        let c = &self.persona.connection;
        let threshold = if c.window_adjust_threshold == 0 {
            let window = c
                .initial_window_size
                .max(c.session.window_on_start.unwrap_or(0));
            u64::from(window / 2).max(1)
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

    /// The order of the messages ending a session: drawn by weight among the persona's
    /// matching `close_orders`, else `close_sequence_pty` / `close_sequence`.
    fn close_sequence(
        &self,
        pty: bool,
        subsystem: bool,
        client_eof: bool,
        eof_after: Option<Duration>,
    ) -> Vec<CloseStep> {
        let s = &self.persona.connection.session;
        let candidates: Vec<&crate::persona::CloseOrder> = s
            .close_orders
            .iter()
            .filter(|o| {
                o.weight > 0
                    && o.pty.is_none_or(|p| p == pty)
                    && o.subsystem.is_none_or(|s| s == subsystem)
                    && o.client_eof.is_none_or(|e| e == client_eof)
                    && o.client_eof_within_ms.is_none_or(|ms| {
                        client_eof && eof_after.is_none_or(|d| d <= Duration::from_millis(ms))
                    })
            })
            .collect();
        let total: u64 = candidates.iter().map(|o| u64::from(o.weight)).sum();
        if total > 0 {
            let mut draw = crate::rng::uniform(self.env.as_ref(), 0, total.saturating_sub(1));
            for o in &candidates {
                let w = u64::from(o.weight);
                if draw < w {
                    return o.sequence.clone();
                }
                draw = draw.saturating_sub(w);
            }
        }
        match (&s.close_sequence_pty, pty) {
            (Some(p), true) => p.clone(),
            _ => s.close_sequence.clone(),
        }
    }

    /// Runs the persona's close sequence once all output has been sent.
    fn try_finish(&mut self, id: u32) -> Flow {
        let session = &self.persona.connection.session;
        let eow_allowed = session.eow_client_software.is_empty()
            || session
                .eow_client_software
                .iter()
                .any(|p| wildcard_match(p, &self.client_software));
        let has_pty = self.channels.get(&id).is_some_and(|c| c.pty.is_some());
        let is_relay = self
            .channels
            .get(&id)
            .is_some_and(|c| matches!(c.kind, ChannelKind::Relay { .. }));
        let client_eof = self.channels.get(&id).is_some_and(|c| c.client_eof);
        let subsystem = self.channels.get(&id).is_some_and(|c| c.subsystem);
        let eof_after = self.channels.get(&id).and_then(|c| c.client_eof_after);
        let ready = self
            .channels
            .get(&id)
            .is_some_and(|c| !c.finished && c.pending.is_empty() && c.exit.is_some());
        if !ready {
            return Ok(());
        }
        let sequence = if is_relay {
            vec![CloseStep::Eof, CloseStep::Close]
        } else {
            self.close_sequence(has_pty, subsystem, client_eof, eof_after)
        };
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
                CloseStep::Eow if !ch.client_eof && eow_allowed => {
                    let mut w = Writer::message(msg::CHANNEL_REQUEST);
                    w.u32(peer).str("eow@openssh.com").bool(false);
                    messages.push(w.into_vec());
                }
                _ => {}
            }
        }
        let remove = ch.close_sent && ch.close_received;
        if remove {
            self.channels.remove(&id);
        }
        if !is_relay {
            self.emit(SshEvent::SessionEnded {
                channel: id,
                status,
            });
        }
        for m in messages {
            self.send(m)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_waiting_for_the_window_is_joined() {
        let mut pending = VecDeque::new();
        for _ in 0..100_000 {
            append_pending(&mut pending, false, b"x");
        }
        append_pending(&mut pending, true, b"e");
        append_pending(&mut pending, false, b"o");
        assert!(pending.len() <= 100_000 / PENDING_CHUNK + 3, "{}", pending.len());
        let bytes: usize = pending.iter().map(|(_, b)| b.len()).sum();
        assert_eq!(bytes, 100_002);
        let order: Vec<bool> = pending.iter().map(|(e, _)| *e).collect();
        assert_eq!(order.get(order.len() - 2..), Some(&[true, false][..]));
    }
}
