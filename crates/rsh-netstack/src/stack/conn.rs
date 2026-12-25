//! One TCP connection: the RFC 9293 state machine, retransmission, windows and timers.
//!
//! The connection never builds IP packets. It emits `SegOut` descriptions; the stack adds
//! the IP layer from the host's persona.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::reasm::Reassembler;
use super::reply::Flow;
use crate::events::{AnomalyKind, ClientSyn, CloseReason, ConnId};
use crate::generators::TsClock;
use crate::persona::{
    CloseAction, DataAfterClose, Exhausted, HalfOpenSpec, MssSource, NetPersona, OldAckLimit,
    OptionLayout, OptionValues, ProbeClass, RenderedOptions, ReplyClass, SackBlocks, SynDataPolicy,
    SynView, TsEcrRule, UrgentPointer, UrgentRule, WindowRule, layout_render_slots,
};
use crate::wire::tcp::{ParsedOptions, TcpFlags};

/// TCP connection states (RFC 9293 §3.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    /// SYN sent, waiting for SYN-ACK.
    SynSent,
    /// SYN received, SYN-ACK sent.
    SynReceived,
    /// Synchronised.
    Established,
    /// FIN sent.
    FinWait1,
    /// FIN acknowledged, waiting for the peer's FIN.
    FinWait2,
    /// Peer's FIN received.
    CloseWait,
    /// Both FINs sent, ours not yet acknowledged.
    Closing,
    /// FIN sent after the peer's.
    LastAck,
    /// Waiting out old duplicates.
    TimeWait,
    /// Gone.
    Closed,
}

pub(crate) fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
pub(crate) fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}
pub(crate) fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}
pub(crate) fn seq_ge(a: u32, b: u32) -> bool {
    seq_le(b, a)
}

/// A segment to send, without the IP layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SegOut {
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub x2: u8,
    pub urgent: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
    pub class: ReplyClass,
    pub ect: bool,
    /// TOS or traffic class bits added to what the persona's rule for `class` gives.
    pub tos: u8,
}

/// A received segment, as the connection needs it.
pub(crate) struct SegIn<'a> {
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub urgent: u16,
    pub opts: &'a ParsedOptions,
    pub payload: &'a [u8],
    /// The IP header carried the "congestion experienced" codepoint.
    pub ce: bool,
    /// The TOS or traffic class the segment arrived with.
    pub tos: u8,
}

impl SegIn<'_> {
    fn has(&self, f: u8) -> bool {
        self.flags.any(f)
    }

    /// Sequence space consumed: payload plus SYN plus FIN.
    fn seg_len(&self) -> u32 {
        let mut n = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        if self.has(TcpFlags::SYN) {
            n = n.wrapping_add(1);
        }
        if self.has(TcpFlags::FIN) {
            n = n.wrapping_add(1);
        }
        n
    }
}

/// Context the stack lends a connection for one operation.
pub(crate) struct Ctx<'a> {
    pub now: Duration,
    /// Host timestamp clock at `now`, before the connection's own offset.
    pub ts_base: u32,
    pub persona: &'a NetPersona,
    pub max_reasm_segs: usize,
    /// SACK ranges remembered per connection.
    pub max_sack_ranges: usize,
    /// Bytes this connection may still add to its buffers (global budget).
    pub headroom: usize,
    pub out: Vec<SegOut>,
    /// Anomalies observed, reported by the stack with the connection's addresses.
    pub anomalies: Vec<AnomalyKind>,
}

impl Ctx<'_> {
    fn ms(ms: u32) -> Duration {
        Duration::from_millis(u64::from(ms))
    }
}

/// What a recovery changed, for the case that it was not needed.
#[derive(Clone, Copy)]
struct Undo {
    /// TSval of the first retransmission.
    sent: u32,
    cwnd: u32,
    ssthresh: u32,
}

/// Push marks remembered per connection.
const MAX_PUSH_ENDS: usize = 512;

/// What every new connection is built from.
pub(crate) struct ConnInit {
    pub id: ConnId,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub iss: u32,
    pub ts_offset: u32,
    /// The persona the connection keeps for its whole life (a later persona change applies
    /// to new connections only).
    pub persona: Arc<NetPersona>,
    /// The host's timestamp clock when the connection opened.
    pub ts_clock: TsClock,
    /// MSS this side advertises (the address family's).
    pub own_mss: u16,
}

/// Error of an application operation on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnError {
    /// Nothing to read, or no room to write, right now.
    #[error("operation would block")]
    WouldBlock,
    /// No such connection (never existed, or released).
    #[error("no such connection")]
    NotFound,
    /// The connection is not yet established.
    #[error("not connected")]
    NotConnected,
    /// Writing after shutdown, or the connection is closed.
    #[error("connection closed")]
    Closed,
    /// The peer reset the connection.
    #[error("connection reset by peer")]
    Reset,
    /// The connection timed out.
    #[error("connection timed out")]
    TimedOut,
    /// The local address is not a decoy address, or the tuple is in use.
    #[error("address unavailable")]
    AddrUnavailable,
    /// A resource limit refused the operation.
    #[error("resource limit reached")]
    Limit,
}

/// What a connection asks the stack to do after a segment, beyond its own output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing more.
    Done,
    /// Answer the segment statelessly as a probe of this class on an open port.
    StatelessReply(ProbeClass),
    /// The same answer sent by the connection this segment ends: it takes the connection's
    /// flow label.
    ClosingReply(ProbeClass, Flow),
}

/// A segment in flight as first sent: the sequence number past it, and whether it carries
/// the FIN.
#[derive(Clone, Copy)]
struct Sent {
    end: u32,
    fin: bool,
}

/// Segments remembered for their retransmission; beyond this the last one grows, and is cut
/// into full segments again when it is retransmitted.
const MAX_SENT_SEGS: usize = 4096;

/// One connection.
pub(crate) struct Conn {
    pub id: ConnId,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub passive: bool,
    pub client_syn: Option<Arc<ClientSyn>>,
    pub persona: Arc<NetPersona>,
    pub ts_clock: TsClock,
    own_mss: u16,

    // Handshake.
    syn_view: SynView,
    syn_urgent: u16,
    syn_tsval: u32,
    hs_tries: usize,
    /// When the first SYN or SYN-ACK was sent.
    hs_sent: Option<Duration>,
    syn_ack_window: u16,
    our_syn: SynView,

    // Negotiated.
    snd_mss: u16,
    /// Largest segment (before options) the link and path allow for now; set by the stack.
    pub(crate) path_mss: Option<u16>,
    snd_wscale: u8,
    rcv_wscale: u8,
    ts_ok: bool,
    sack_ok: bool,
    ecn_ok: bool,
    /// A CE mark arrived and no CWR since: what we send carries ECE.
    congestion_seen: bool,
    /// The window was cut for an ECE: the next new data carries CWR.
    cwr_due: bool,
    /// Sequence to be acknowledged before another ECE cuts the window.
    echo_until: Option<u32>,
    /// Segments acknowledged towards the next step of congestion avoidance.
    ca_credit: u32,
    ts_offset: u32,
    ts_recent: u32,
    seg_opt_len: u16,

    // Send side.
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    /// Largest window the peer has offered.
    max_snd_wnd: u32,
    /// Sequence space the peer has acknowledged after the handshake.
    bytes_acked: u64,
    snd_wl1: u32,
    snd_wl2: u32,
    send_buf: VecDeque<u8>,
    send_cap: usize,
    fin_queued: bool,
    /// The application closed its side; the FIN is queued by the next output, which knows
    /// the time.
    close_pending: bool,
    /// The acknowledgment about to leave comes from the full socket, although the state is
    /// already TIME-WAIT.
    last_full_ack: bool,
    /// FIN-WAIT-2 was entered by a segment that carried the peer's FIN as well.
    fin_with_fin_ack: bool,
    fin_acked: bool,

    // Receive side.
    irs: u32,
    rcv_nxt: u32,
    rcv_off: u64,
    rcv_adv: u32,
    rcv_buf: VecDeque<u8>,
    rcv_cap: usize,
    /// Limit of the advertised window under `window_growth`.
    rcv_limit: u32,
    reasm: Reassembler,
    rcv_fin_seq: Option<u32>,
    fin_rcvd: bool,
    /// Offsets of the most recent out-of-order arrivals (SACK block order, RFC 2018).
    sack_recent: VecDeque<u64>,
    /// Data held from the SYN until the handshake completes (`syn_data: queue`).
    syn_data: Vec<u8>,
    /// Stream offset of the received urgent byte not yet delivered.
    rcv_urg_off: Option<u64>,
    /// The urgent byte taken out of the stream (`urgent.out_of_band`).
    oob: Option<u8>,
    urg_reported: bool,
    /// Sequence one past the last urgent byte queued for sending.
    snd_up: Option<u32>,
    /// Ranges the peer reported in SACK blocks, beyond `snd_una` (sequence space, disjoint).
    sacked: Vec<(u32, u32)>,
    in_recovery: bool,
    recover: u32,
    high_rxt: u32,
    /// Timestamp of the first retransmission of this recovery and the window it cut, while
    /// it may still be undone.
    undo: Option<Undo>,
    /// The application disabled Nagle's algorithm.
    nodelay: bool,

    // Timers.
    rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    rtt_probe: Option<(u32, Duration)>,
    /// When the timed segment left, kept through a fast retransmission: data of its flight
    /// that the peer reports out of order was not sent again.
    flight_sent: Option<Duration>,
    retx_deadline: Option<Duration>,
    retx_count: u8,
    delack_deadline: Option<Duration>,
    unacked_segs: u8,
    ack_now: bool,
    keepalive_deadline: Option<Duration>,
    ka_probes: u8,
    persist_deadline: Option<Duration>,
    persist_shift: u8,
    /// How often the connection's flow label was redrawn (see `FlowLabelRule::PerConnection`).
    flow_generation: u32,
    /// When data was last sent, for the restart of the window after an idle time.
    data_sent_at: Option<Duration>,
    /// TSval of the first and of the latest SYN-ACK of a passive open.
    synack_ts: (u32, u32),
    persist_unanswered: u8,
    state_deadline: Option<Duration>,

    // Acknowledgment and probing behaviour.
    /// Data segments still to be acknowledged at once ("quick ACK" mode).
    quick_left: u8,
    /// When data last arrived.
    last_data_at: Option<Duration>,
    /// Estimate of the peer's full segment: the longest payload seen, at least 536.
    rcv_mss: usize,
    /// Bytes of the receive buffer that precede the urgent mark.
    urg_mark: Option<usize>,
    /// Sequence one past the last short segment sent.
    snd_sml: Option<u32>,
    /// The application answers quickly: acknowledgments wait to ride on its replies.
    interactive: bool,
    /// An acknowledgment is due as soon as the application has read what arrived.
    ack_when_read: bool,
    /// When a segment that could not be accepted was last answered.
    invalid_ack_at: Option<Duration>,
    /// The retransmission timer is a tail loss probe, and whether this flight had one.
    probe_armed: bool,
    /// The end of what the loss probe covered, until that is acknowledged.
    probe_end: Option<u32>,
    /// Sequence one past the last segment sent with PSH.
    pushed_seq: u32,
    /// End sequence numbers of the unacknowledged segments sent with PSH, kept under
    /// `push_every_segments` so that a retransmission carries the flag only where the first
    /// transmission did (bounded).
    push_ends: VecDeque<u32>,
    /// The unacknowledged segments, kept under `retransmit_as_sent` (bounded).
    sent: VecDeque<Sent>,
    /// The acknowledgment number sent last (RFC 7323 `Last.ACK.sent`).
    ack_sent: u32,
    /// Duplicate data to report in the next acknowledgment (RFC 2883).
    dsack: Option<(u32, u32)>,

    // Congestion.
    cwnd: u32,
    ssthresh: u32,
    dupacks: u8,

    // Accounting and application.
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub app_attached: bool,
    pub app_closed: bool,
    pub close_reason: Option<CloseReason>,
    pub just_established: bool,
    pub touched: bool,
    pub timer_key: Option<Duration>,
    pub entered_time_wait: bool,
    pub pending: bool,
    pub closed_reported: bool,
    pub tw_counted: bool,
}

impl Conn {
    fn blank(init: ConnInit, state: TcpState, passive: bool) -> Conn {
        let ConnInit {
            id,
            local,
            remote,
            iss,
            ts_offset,
            persona,
            ts_clock,
            own_mss,
        } = init;
        let c = &persona.tcp.connection;
        Conn {
            id,
            local,
            remote,
            state,
            passive,
            client_syn: None,
            own_mss,
            ts_clock,
            syn_view: SynView::default(),
            syn_urgent: 0,
            syn_tsval: 0,
            hs_tries: 0,
            hs_sent: None,
            syn_ack_window: 0,
            our_syn: SynView::default(),
            snd_mss: persona.default_peer_mss(remote.ip()),
            path_mss: None,
            snd_wscale: 0,
            rcv_wscale: 0,
            ts_ok: false,
            sack_ok: false,
            ecn_ok: false,
            congestion_seen: false,
            cwr_due: false,
            echo_until: None,
            ca_credit: 0,
            ts_offset,
            ts_recent: 0,
            seg_opt_len: 0,
            iss,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_max: iss.wrapping_add(1),
            snd_wnd: 0,
            max_snd_wnd: 0,
            bytes_acked: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            send_buf: VecDeque::new(),
            send_cap: usize::try_from(c.snd_buffer).unwrap_or(usize::MAX),
            fin_queued: false,
            close_pending: false,
            last_full_ack: false,
            fin_with_fin_ack: false,
            fin_acked: false,
            irs: 0,
            rcv_nxt: 0,
            rcv_off: 0,
            rcv_adv: 0,
            rcv_buf: VecDeque::new(),
            rcv_cap: usize::try_from(
                c.window_growth
                    .map_or(c.rcv_buffer, |g| g.capacity.max(c.rcv_buffer)),
            )
            .unwrap_or(usize::MAX),
            rcv_limit: 0,
            reasm: Reassembler::with_policy(c.reassembly),
            rcv_fin_seq: None,
            fin_rcvd: false,
            sack_recent: VecDeque::new(),
            syn_data: Vec::new(),
            rcv_urg_off: None,
            oob: None,
            urg_reported: false,
            snd_up: None,
            sacked: Vec::new(),
            in_recovery: false,
            recover: iss,
            high_rxt: iss,
            undo: None,
            nodelay: false,
            rto: Ctx::ms(c.rto.initial_ms),
            srtt: None,
            rttvar: Duration::ZERO,
            rtt_probe: None,
            flight_sent: None,
            retx_deadline: None,
            retx_count: 0,
            delack_deadline: None,
            unacked_segs: 0,
            ack_now: false,
            keepalive_deadline: None,
            ka_probes: 0,
            persist_deadline: None,
            persist_shift: 0,
            flow_generation: 0,
            data_sent_at: None,
            synack_ts: (0, 0),
            persist_unanswered: 0,
            state_deadline: None,
            quick_left: c.quick_acks,
            last_data_at: None,
            rcv_mss: 536,
            urg_mark: None,
            snd_sml: None,
            interactive: false,
            ack_when_read: false,
            invalid_ack_at: None,
            probe_armed: false,
            probe_end: None,
            pushed_seq: iss.wrapping_add(1),
            push_ends: VecDeque::new(),
            sent: VecDeque::new(),
            ack_sent: 0,
            dsack: None,
            cwnd: 0,
            ssthresh: u32::MAX / 2,
            dupacks: 0,
            bytes_in: 0,
            bytes_out: 0,
            app_attached: false,
            app_closed: false,
            close_reason: None,
            just_established: false,
            touched: false,
            timer_key: None,
            entered_time_wait: false,
            pending: false,
            closed_reported: false,
            tw_counted: false,
            persona,
        }
    }

    /// Negotiated parameters of a passive open from what the SYN offered (`view`) and what
    /// this side's SYN-ACK carried (`rendered`).
    fn negotiate_passive(&mut self, view: SynView, rendered: &RenderedOptions, ctx: &Ctx<'_>) {
        let p = ctx.persona;
        let v = &p.tcp.syn_validation;
        let sa = &p.tcp.syn_ack;
        let peer_mss = v
            .offered_mss(view.mss)
            .unwrap_or_else(|| p.default_peer_mss(self.remote.ip()))
            .max(v.min_peer_mss);
        self.syn_view = view;
        self.sack_ok = rendered.sack_permitted && view.sack_permitted;
        self.ts_ok = rendered.timestamp && view.timestamp;
        if rendered.window_scale
            && let Some(ws) = view.window_scale
        {
            self.snd_wscale = ws.min(v.max_window_scale);
            self.rcv_wscale = sa.window_scale;
        }
        self.snd_mss = peer_mss.min(self.own_mss).max(1);
        self.ecn_ok = view.ecn_setup && sa.ecn.setup_reply.any(TcpFlags::ECE);
        self.syn_ack_window = eval_window(&sa.window, &view, self.own_mss, peer_mss);
        self.rcv_adv = self.rcv_nxt.wrapping_add(u32::from(self.syn_ack_window));
        self.rcv_limit = u32::from(self.syn_ack_window);
        self.init_cwnd(p);
        self.measure_seg_options(ctx);
    }

    /// A connection opened by a SYN to a listening port. Returns it with its SYN-ACK queued.
    pub(crate) fn passive(
        init: ConnInit,
        seg: &SegIn<'_>,
        view: SynView,
        ctx: &mut Ctx<'_>,
    ) -> Conn {
        let p = ctx.persona;
        let mut c = Conn::blank(init, TcpState::SynReceived, true);
        c.syn_urgent = seg.urgent;
        c.syn_tsval = seg.opts.timestamp.map(|t| t.0).unwrap_or(0);
        c.irs = seg.seq;
        c.rcv_nxt = seg.seq.wrapping_add(1);
        c.set_send_window_unscaled(seg.window);
        c.snd_wl1 = seg.seq;
        c.snd_wl2 = 0;
        let sa = &p.tcp.syn_ack;
        let rendered = sa.options.render(&view, &c.option_values(ctx, 0));
        c.negotiate_passive(view, &rendered, ctx);
        if c.ts_ok {
            c.ts_recent = seg.opts.timestamp.map(|t| t.0).unwrap_or(0);
        }
        if !seg.payload.is_empty() {
            let keep = seg
                .payload
                .len()
                .min(c.rcv_cap)
                .min(usize::from(c.syn_ack_window).max(1))
                .min(ctx.headroom);
            let data = seg.payload.get(..keep).unwrap_or(&[]);
            match p.tcp.syn_data {
                SynDataPolicy::Discard => {}
                SynDataPolicy::Queue => c.syn_data = data.to_vec(),
                SynDataPolicy::Accept => {
                    c.rcv_buf.extend(data);
                    c.advance_rcv(u32::try_from(data.len()).unwrap_or(0));
                    c.rcv_adv = c
                        .rcv_adv
                        .wrapping_add(u32::try_from(data.len()).unwrap_or(0));
                }
            }
            ctx.headroom = ctx.headroom.saturating_sub(keep);
        }
        let first = sa.retransmit.timeouts_ms.first().copied().unwrap_or(1000);
        c.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(first)));
        c.hs_sent = Some(ctx.now);
        c.synack_ts = (c.tsval(ctx), c.tsval(ctx));
        let synack = c.syn_ack(ctx);
        ctx.out.push(synack);
        c
    }

    /// Which flow label the connection's segments carry.
    pub(crate) fn flow(&self) -> Flow {
        Flow::Connection(self.id, self.flow_generation)
    }

    /// Sends the SYN-ACK again: a new flow label, and a later timestamp.
    fn resend_syn_ack(&mut self, ctx: &mut Ctx<'_>) {
        self.flow_generation = self.flow_generation.wrapping_add(1);
        self.synack_ts.1 = self.tsval(ctx);
        let synack = self.syn_ack(ctx);
        ctx.out.push(synack);
    }

    /// A connection completed by the final ACK of a SYN-cookie handshake: established at
    /// once, its parameters restored from the cookie (`view`), the layout of the cookie
    /// SYN-ACK and the ACK itself.
    pub(crate) fn from_cookie(
        init: ConnInit,
        seg: &SegIn<'_>,
        view: SynView,
        layout: &OptionLayout,
        ctx: &mut Ctx<'_>,
    ) -> Conn {
        let mut c = Conn::blank(init, TcpState::Established, true);
        c.irs = seg.seq.wrapping_sub(1);
        c.rcv_nxt = seg.seq;
        let rendered = layout.render(&view, &c.option_values(ctx, 0));
        c.negotiate_passive(view, &rendered, ctx);
        let cookies = ctx.persona.tcp.syn_cookies.as_ref();
        if let Some(rule) = cookies.and_then(|s| s.established_window.as_ref()) {
            let peer = view.mss.unwrap_or(c.own_mss);
            // A window in whole segments counts segments of the size the cookie holds.
            let segment = match rule {
                WindowRule::WholeSegments { .. } => peer,
                _ => c.own_mss,
            };
            c.syn_ack_window = eval_window(rule, &SynView::default(), segment, peer);
            c.rcv_adv = c.rcv_nxt.wrapping_add(u32::from(c.syn_ack_window));
            c.rcv_limit = u32::from(c.syn_ack_window);
        }
        c.ts_ok = c.ts_ok && seg.opts.timestamp.is_some();
        if c.ts_ok {
            c.ts_recent = seg.opts.timestamp.map(|t| t.0).unwrap_or(0);
        }
        c.ack_sent = c.rcv_nxt;
        c.snd_una = c.iss.wrapping_add(1);
        c.snd_nxt = c.snd_una;
        c.snd_max = c.snd_una;
        c.set_send_window(seg.window);
        c.snd_wl1 = seg.seq;
        c.snd_wl2 = seg.ack;
        c.just_established = true;
        c.restart_keepalive(ctx);
        c.mark();
        c
    }

    /// A connection opened by the application. Returns it with its SYN queued.
    pub(crate) fn active(init: ConnInit, ctx: &mut Ctx<'_>) -> Conn {
        let p = ctx.persona;
        let mut c = Conn::blank(init, TcpState::SynSent, false);
        let ao = &p.tcp.active_open;
        let rendered = layout_render_slots(ao.options.iter(), ao.padding, &c.option_values(ctx, 0));
        c.our_syn = SynView {
            mss: rendered.mss.then_some(c.own_mss),
            window_scale: rendered.window_scale.then_some(p.tcp.syn_ack.window_scale),
            sack_permitted: rendered.sack_permitted,
            timestamp: rendered.timestamp,
            ecn_setup: ao.ecn_setup,
        };
        c.app_attached = true;
        let first = ao.retransmit.timeouts_ms.first().copied().unwrap_or(1000);
        c.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(first)));
        c.hs_sent = Some(ctx.now);
        // What the SYN-ACK has to be compared with.
        c.syn_ack_window = c.active_window(p);
        let syn = c.syn(ctx);
        ctx.out.push(syn);
        c
    }

    /// The window of the SYN of an active open.
    fn active_window(&self, p: &NetPersona) -> u16 {
        let ao = &p.tcp.active_open;
        match &ao.window_rule {
            Some(rule) => eval_window(rule, &SynView::default(), self.own_mss, self.own_mss),
            None => ao.window,
        }
    }

    /// Takes the round-trip time of the handshake, when the persona does and nothing was sent
    /// twice.
    fn sample_handshake(&mut self, ctx: &Ctx<'_>) {
        let sent = self.hs_sent.take();
        if ctx.persona.tcp.connection.rto.sample_handshake
            && self.hs_tries == 0
            && let Some(sent) = sent
        {
            self.rtt_sample(ctx, ctx.now.saturating_sub(sent));
        }
    }

    fn init_cwnd(&mut self, p: &NetPersona) {
        self.cwnd = u32::from(p.tcp.connection.initial_cwnd_segments)
            .saturating_mul(u32::from(self.snd_mss));
    }

    fn tsval(&self, ctx: &Ctx<'_>) -> u32 {
        ctx.ts_base.wrapping_add(self.ts_offset)
    }

    fn option_values(&self, ctx: &Ctx<'_>, tsecr: u32) -> OptionValues {
        OptionValues {
            mss: self.own_mss,
            window_scale: ctx.persona.tcp.syn_ack.window_scale,
            timestamp: (self.tsval(ctx), tsecr),
            sack_blocks: SackBlocks::default(),
        }
    }

    /// SACK blocks of the out-of-order data held: the block of the most recent arrival first,
    /// then the other recent ones, then the rest in sequence order (RFC 2018 §4).
    fn sack_blocks(&self) -> SackBlocks {
        let mut out = SackBlocks::default();
        if !self.sack_ok {
            return out;
        }
        if let Some(block) = self.dsack {
            let _ = out.push(block);
        }
        let ranges = self.held_ranges();
        if ranges.is_empty() {
            return out;
        }
        // The pieces of the reassembler, and a FIN.
        let mut used = [false; 65];
        let mut emit = |i: usize, out: &mut SackBlocks| {
            if let (Some(u), Some(r)) = (used.get_mut(i), ranges.get(i))
                && !*u
            {
                *u = true;
                let _ = out.push((self.seq_of(r.0), self.seq_of(r.1)));
            }
        };
        for off in &self.sack_recent {
            if let Some(i) = ranges.iter().position(|r| r.0 <= *off && *off < r.1) {
                emit(i, &mut out);
            }
        }
        for i in 0..ranges.len().min(65) {
            if out.as_slice().len() >= 4 {
                break;
            }
            emit(i, &mut out);
        }
        out
    }

    fn negotiated_view(&self) -> SynView {
        SynView {
            mss: Some(self.snd_mss),
            window_scale: (self.rcv_wscale > 0 || self.snd_wscale > 0).then_some(self.snd_wscale),
            sack_permitted: self.sack_ok,
            timestamp: self.ts_ok,
            ecn_setup: self.ecn_ok,
        }
    }

    fn measure_seg_options(&mut self, ctx: &Ctx<'_>) {
        let len = self.seg_options(ctx).len();
        self.seg_opt_len = u16::try_from(len).unwrap_or(40);
    }

    fn seg_options(&self, ctx: &Ctx<'_>) -> Vec<u8> {
        let p = ctx.persona;
        let mut vals = self.option_values(ctx, self.ts_recent);
        vals.sack_blocks = self.sack_blocks();
        p.tcp
            .connection
            .segment_options
            .render(&self.negotiated_view(), &vals)
            .bytes
    }

    /// SYN-ACK (first transmission or retransmission).
    fn syn_ack(&self, ctx: &Ctx<'_>) -> SegOut {
        let sa = &ctx.persona.tcp.syn_ack;
        let tsecr = match sa.tsecr {
            TsEcrRule::Echo => self.syn_tsval,
            TsEcrRule::Zero => 0,
        };
        let mss = if sa.mss.clamp_to_peer {
            self.syn_view
                .mss
                .map_or(self.own_mss, |m| m.min(self.own_mss))
        } else {
            self.own_mss
        };
        let mut vals = self.option_values(ctx, tsecr);
        vals.mss = mss;
        let opts = sa.options.render(&self.syn_view, &vals);
        let mut flags = TcpFlags::SYN | TcpFlags::ACK;
        if self.syn_view.ecn_setup {
            flags |= sa.ecn.setup_reply.0;
        }
        SegOut {
            seq: self.iss,
            ack: self.rcv_nxt,
            flags: TcpFlags(flags),
            window: self.syn_ack_window,
            x2: sa.quirks.x2,
            urgent: urgent_value(sa.quirks.urgent, self.syn_urgent),
            options: opts.bytes,
            payload: Vec::new(),
            class: ReplyClass::SynAck,
            ect: false,
            tos: 0,
        }
    }

    /// SYN of an active open.
    fn syn(&self, ctx: &Ctx<'_>) -> SegOut {
        let ao = &ctx.persona.tcp.active_open;
        let opts = layout_render_slots(ao.options.iter(), ao.padding, &self.option_values(ctx, 0));
        let mut flags = TcpFlags::SYN;
        if ao.ecn_setup {
            flags |= TcpFlags::ECE | TcpFlags::CWR;
        }
        SegOut {
            seq: self.iss,
            ack: 0,
            flags: TcpFlags(flags),
            window: self.syn_ack_window,
            x2: 0,
            urgent: 0,
            options: opts.bytes,
            payload: Vec::new(),
            class: ReplyClass::ActiveOpen,
            ect: false,
            tos: 0,
        }
    }

    /// Bytes held in buffers.
    pub(crate) fn buffered(&self) -> usize {
        self.send_buf
            .len()
            .saturating_add(self.rcv_buf.len())
            .saturating_add(self.reasm.bytes())
            .saturating_add(self.syn_data.len())
    }

    pub(crate) fn is_half_open(&self) -> bool {
        self.state == TcpState::SynReceived
    }

    /// Forgets a connection still waiting for its handshake, when `seq` is that of its
    /// SYN-ACK (RFC 5927 §4).
    pub(crate) fn abort_half_open(&mut self, seq: u32) {
        if self.state == TcpState::SynReceived && self.passive && seq == self.iss {
            self.close(CloseReason::Aborted);
        }
    }

    pub(crate) fn rcv_nxt(&self) -> u32 {
        self.rcv_nxt
    }

    /// Earliest timer.
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        [
            self.retx_deadline,
            self.delack_deadline,
            self.keepalive_deadline,
            self.persist_deadline,
            self.state_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn mark(&mut self) {
        self.touched = true;
    }

    fn close(&mut self, reason: CloseReason) {
        if self.state == TcpState::Closed {
            return;
        }
        tracing::trace!(conn = self.id, from = ?self.state, ?reason, "connection closed");
        self.state = TcpState::Closed;
        self.close_reason = Some(reason);
        self.retx_deadline = None;
        self.delack_deadline = None;
        self.keepalive_deadline = None;
        self.persist_deadline = None;
        self.state_deadline = None;
        self.send_buf.clear();
        self.reasm.clear();
        if reason != CloseReason::Normal {
            self.rcv_buf.clear();
        }
        self.mark();
    }

    fn enter_time_wait(&mut self, ctx: &Ctx<'_>) {
        self.state = TcpState::TimeWait;
        self.entered_time_wait = true;
        self.retx_deadline = None;
        self.persist_deadline = None;
        self.keepalive_deadline = None;
        self.state_deadline = Some(
            ctx.now
                .saturating_add(Ctx::ms(ctx.persona.tcp.connection.time_wait_ms)),
        );
        self.mark();
    }

    /// The reply class of a segment of this connection.
    fn class(&self) -> ReplyClass {
        let half_open = self.state == TcpState::SynReceived && self.passive;
        if half_open || self.state == TcpState::TimeWait {
            ReplyClass::Minisocket
        } else {
            ReplyClass::Established
        }
    }

    fn reset_segment(&self, ctx: &Ctx<'_>) -> SegOut {
        let c = &ctx.persona.tcp.connection;
        let window = if c.reset_window_current {
            self.window_value()
        } else {
            c.reset_window
        };
        SegOut {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: c.reset_flags,
            window,
            x2: 0,
            urgent: 0,
            options: Vec::new(),
            payload: Vec::new(),
            class: self.class(),
            ect: false,
            tos: 0,
        }
    }

    /// A reset sent on the system's own initiative to the peer of a synchronised connection.
    fn active_reset(&self, ctx: &Ctx<'_>) -> SegOut {
        let mut rst = self.reset_segment(ctx);
        if ctx.persona.tcp.connection.reset_with_options {
            rst.options = self.seg_options(ctx);
        }
        rst
    }

    /// Window field value for an outgoing segment; records the advertised right edge.
    fn window_field(&mut self) -> u16 {
        let field = self.window_value();
        let edge = self
            .rcv_nxt
            .wrapping_add(u32::from(field) << self.rcv_wscale);
        if seq_gt(edge, self.rcv_adv) {
            self.rcv_adv = edge;
        }
        field
    }

    /// The window field a segment would carry now.
    fn window_value(&self) -> u16 {
        // A half-open connection repeats what its SYN-ACK offered, scaled down.
        if self.state == TcpState::SynReceived && self.passive {
            return u16::try_from(u32::from(self.syn_ack_window) >> self.rcv_wscale)
                .unwrap_or(u16::MAX);
        }
        if self.rcv_wscale == 0 && self.persona.tcp.connection.unscaled_window_in_segments {
            return self.unscaled_window();
        }
        let max = (65_535u64) << self.rcv_wscale;
        let free =
            u32::try_from(u64::try_from(self.room()).unwrap_or(u64::MAX).min(max)).unwrap_or(0);
        // The new window, rounded down to the scale unit (up once it has grown past the
        // SYN-ACK's, as observed); but the right edge already advertised never moves left
        // (RFC 9293 §3.8.6.2.2): when it would, the old edge is kept and rounded up, as common
        // stacks do.
        let grown = self.persona.tcp.connection.window_growth.is_some()
            && self.rcv_limit > u32::from(self.syn_ack_window);
        let down = if grown {
            free.div_ceil(1u32 << self.rcv_wscale)
        } else {
            free >> self.rcv_wscale
        }
        .min(65_535);
        let old = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let old = if (old as i32) < 0 { 0 } else { old };
        let field = if down << self.rcv_wscale >= old {
            down
        } else {
            old.div_ceil(1u32 << self.rcv_wscale).min(65_535)
        };
        u16::try_from(field).unwrap_or(u16::MAX)
    }

    /// Bytes the advertised window may offer past `rcv_nxt`.
    fn room(&self) -> usize {
        let held = self.rcv_buf.len().saturating_add(self.reasm.bytes());
        let free = self.rcv_cap.saturating_sub(held);
        match self.persona.tcp.connection.window_growth {
            Some(_) => free.min(usize::try_from(self.rcv_limit).unwrap_or(usize::MAX)),
            None => free,
        }
    }

    /// The window of a connection without scaling under `unscaled_window_in_segments`.
    fn unscaled_window(&self) -> u16 {
        let free = usize::from(self.syn_ack_window)
            .min(self.rcv_cap)
            .saturating_sub(self.rcv_buf.len())
            .saturating_sub(self.reasm.bytes());
        let free = u32::try_from(free).unwrap_or(u32::MAX);
        let segment = u32::try_from(self.rcv_mss).unwrap_or(u32::MAX).max(1);
        let left = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let left = if (left as i32) < 0 { 0 } else { left };
        // The right edge stays until it can move by a whole segment.
        let window = if left.saturating_add(segment) <= free {
            (free / segment).saturating_mul(segment).max(left)
        } else {
            left
        };
        u16::try_from(window).unwrap_or(u16::MAX)
    }

    /// Queues a segment of the synchronised connection.
    fn push_seg(&mut self, ctx: &mut Ctx<'_>, seq: u32, flags: u8, payload: Vec<u8>) {
        let window = self.window_field();
        let options = self.seg_options(ctx);
        let ecn = &ctx.persona.tcp.syn_ack.ecn;
        let new_data = !payload.is_empty() && seq_ge(seq, self.snd_max);
        // Keep-alive probes lie before `snd_una` and do not count.
        if !payload.is_empty() && seq_ge(seq, self.snd_una) {
            self.data_sent_at = Some(ctx.now);
        }
        let ect = self.ecn_ok
            && ecn.mark_data_ect
            && !payload.is_empty()
            && (new_data || !ecn.retransmissions_not_ect);
        if flags & TcpFlags::ACK != 0 {
            self.delack_deadline = None;
            self.unacked_segs = 0;
            self.ack_now = false;
            self.ack_when_read = false;
            self.dsack = None;
        }
        let mut flags = flags;
        if self.congestion_seen && flags & TcpFlags::RST == 0 {
            flags |= TcpFlags::ECE;
        }
        if new_data && std::mem::take(&mut self.cwr_due) {
            flags |= TcpFlags::CWR;
        }
        let mut urgent = 0u16;
        if let Some(up) = self.snd_up
            && seq_lt(seq, up)
            && flags & TcpFlags::RST == 0
        {
            let ptr = match ctx.persona.tcp.connection.urgent.pointer {
                UrgentPointer::AfterLast => up.wrapping_sub(seq),
                UrgentPointer::AtLast => up.wrapping_sub(seq).wrapping_sub(1),
            };
            flags |= TcpFlags::URG;
            urgent = u16::try_from(ptr).unwrap_or(u16::MAX);
        }
        self.ack_sent = self.rcv_nxt;
        ctx.out.push(SegOut {
            seq,
            ack: self.rcv_nxt,
            flags: TcpFlags(flags),
            window,
            x2: 0,
            urgent,
            options,
            payload,
            class: if std::mem::take(&mut self.last_full_ack) {
                ReplyClass::Established
            } else {
                self.class()
            },
            ect,
            tos: 0,
        });
    }

    fn arm_retx(&mut self, ctx: &Ctx<'_>) {
        if self.retx_deadline.is_none() {
            let wait = self.probe_timeout(ctx);
            self.probe_armed = wait.is_some();
            self.retx_deadline = Some(ctx.now.saturating_add(wait.unwrap_or(self.rto)));
        }
    }

    /// Moves the timer to the probe of what is now in flight. A retransmission timer that
    /// would fire earlier stays.
    fn schedule_probe(&mut self, ctx: &Ctx<'_>) {
        let Some(wait) = self.probe_timeout(ctx) else {
            return;
        };
        let at = ctx.now.saturating_add(wait);
        if self.probe_armed || self.retx_deadline.is_none_or(|d| d > at) {
            self.retx_deadline = Some(at);
            self.probe_armed = true;
        }
    }

    /// The wait before a tail loss probe: two round trips, with the minimum RTO added when
    /// one segment is in flight, never longer than the RTO. `None` when the flight gets none.
    fn probe_timeout(&self, ctx: &Ctx<'_>) -> Option<Duration> {
        let c = &ctx.persona.tcp.connection;
        if !c.tail_loss_probe
            || !self.sack_ok
            || self.probe_end.is_some()
            || self.in_recovery
            || self.retx_count != 0
            || !self.can_send_state()
        {
            return None;
        }
        // One segment in flight, counted where the segments sent are recorded.
        let one = if c.retransmit_as_sent && !self.sent.is_empty() {
            self.sent.len() == 1
        } else {
            self.snd_max.wrapping_sub(self.snd_una) <= u32::from(self.snd_mss)
        };
        let extra = if one {
            Ctx::ms(c.rto.min_ms)
        } else {
            Ctx::ms(c.probe_floor_ms)
        };
        let wait = self.srtt?.saturating_mul(2).saturating_add(extra);
        Some(wait.min(self.rto).max(Duration::from_millis(1)))
    }

    /// A tail loss probe (RFC 8985): one new segment past the congestion window when data
    /// waits and the peer's window takes it, else the newest unacknowledged segment again.
    /// Neither backs the timer off.
    fn send_probe(&mut self, ctx: &mut Ctx<'_>) {
        if self.probe_with_new_data(ctx) {
            return;
        }
        if ctx.persona.tcp.connection.retransmit_as_sent {
            self.repeat_last(ctx);
            return;
        }
        let flight = usize::try_from(self.snd_max.wrapping_sub(self.snd_una)).unwrap_or(0);
        let data = self.send_buf.len().min(flight);
        if data == 0 {
            self.retransmit_first(ctx);
            return;
        }
        let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len).max(1);
        let start = data.saturating_sub(data % eff_mss);
        let start = if start == data {
            data.saturating_sub(eff_mss)
        } else {
            start
        };
        let payload: Vec<u8> = self.send_buf.range(start..data).copied().collect();
        let seq = self.snd_una.wrapping_add(u32::try_from(start).unwrap_or(0));
        let end = seq.wrapping_add(u32::try_from(payload.len()).unwrap_or(0));
        // Nothing but the head is sent again from beyond a window that has closed since
        // (RFC 9293 §3.8.6; Linux refuses it).
        if seq != self.snd_una && seq_ge(seq, self.snd_una.wrapping_add(self.snd_wnd)) {
            return;
        }
        let mut flags = self.resend_flags(ctx, seq, end, data == self.send_buf.len(), true);
        if self.fin_sent() && !self.fin_acked && data == self.send_buf.len() {
            flags |= TcpFlags::FIN;
        }
        self.push_seg(ctx, seq, flags, payload);
        self.rtt_probe = None;
    }

    /// The loss probe under `retransmit_as_sent`: the segment sent last again (the FIN
    /// alone when it left alone), or the last full-segment part of it.
    fn repeat_last(&mut self, ctx: &mut Ctx<'_>) {
        let Some(last) = self.sent.back().copied() else {
            return;
        };
        let una = self.snd_una;
        let before = self.sent.len().checked_sub(2);
        let start = before.and_then(|i| self.sent.get(i)).map_or(una, |x| x.end);
        let data = last
            .end
            .wrapping_sub(u32::from(last.fin))
            .wrapping_sub(start);
        // Nothing of it may be left: the peer acknowledged into it.
        let data = if (data as i32) < 0 { 0 } else { data };
        let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len).max(1);
        let full = u32::try_from(eff_mss).unwrap_or(u32::MAX);
        let skip = if data > full {
            data - match data % full {
                0 => full,
                rest => rest,
            }
        } else {
            0
        };
        self.resend_from(ctx, start.wrapping_add(skip), eff_mss, true);
    }

    /// What a retransmission from `seq` carries under `retransmit_as_sent`: the rest of the
    /// segment first sent there, cut to `limit` bytes of data, and with `retransmit_collapse`
    /// the following ones while all of them fit. Returns the bytes of data and whether the
    /// FIN goes with them; `None` for what was never sent.
    fn sent_span(&self, ctx: &Ctx<'_>, seq: u32, limit: usize) -> Option<(usize, bool)> {
        let una = self.snd_una;
        let rel = |s: u32| s.wrapping_sub(una);
        let at = rel(seq);
        let index = self.sent.partition_point(|x| rel(x.end) <= at);
        let first = self.sent.get(index)?;
        let data_end = |x: &Sent| rel(x.end).saturating_sub(u32::from(x.fin));
        let size = |from: u32, to: u32| usize::try_from(to.saturating_sub(from)).unwrap_or(0);
        let mut len = size(at, data_end(first));
        if len > limit {
            return Some((limit, false));
        }
        let mut fin = first.fin;
        if ctx.persona.tcp.connection.retransmit_collapse && len < limit {
            let mut from = rel(first.end);
            // Each step adds data or the FIN, which ends the walk.
            for next in self.sent.range(index + 1..) {
                let more = size(from, data_end(next));
                if fin || more > limit - len {
                    break;
                }
                len += more;
                fin = next.fin;
                from = rel(next.end);
            }
        }
        Some((len, fin))
    }

    /// Sends again what was first sent from `seq`, at most `limit` bytes of data, within the
    /// peer's window (all of it goes from `snd_una`, as a probe of a closed window).
    /// Returns the sequence number past what left.
    fn resend_from(
        &mut self,
        ctx: &mut Ctx<'_>,
        seq: u32,
        limit: usize,
        always_push: bool,
    ) -> Option<u32> {
        let off = usize::try_from(seq.wrapping_sub(self.snd_una)).unwrap_or(usize::MAX);
        let window = self.snd_wnd.saturating_sub(seq.wrapping_sub(self.snd_una));
        let limit = match usize::try_from(window).unwrap_or(usize::MAX) {
            0 if seq != self.snd_una => return None,
            0 => limit,
            window => limit.min(window),
        };
        let (n, fin) = self.sent_span(ctx, seq, limit)?;
        let n = n.min(self.send_buf.len().saturating_sub(off));
        if n == 0 && !fin {
            return None;
        }
        let payload: Vec<u8> = if n == 0 {
            Vec::new()
        } else {
            self.send_buf.range(off..off + n).copied().collect()
        };
        let end = seq.wrapping_add(u32::try_from(n).unwrap_or(0));
        let mut flags = if n == 0 {
            TcpFlags::ACK
        } else {
            self.resend_flags(ctx, seq, end, off + n == self.send_buf.len(), always_push)
        };
        if fin {
            flags |= TcpFlags::FIN;
        }
        self.push_seg(ctx, seq, flags, payload);
        self.rtt_probe = None;
        Some(end.wrapping_add(u32::from(fin)))
    }

    /// After a timeout, or a smaller path: what was sent before `snd_max` goes again as it
    /// was first sent, as many segments at a time as the congestion window counts.
    fn retransmit_pending(&mut self, ctx: &mut Ctx<'_>) -> bool {
        let mut sent_any = false;
        let mss = u32::from(self.snd_mss).max(1);
        let window = usize::try_from(self.cwnd / mss)
            .unwrap_or(usize::MAX)
            .max(1);
        let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len);
        while seq_lt(self.snd_nxt, self.snd_max) {
            if self.snd_wnd == 0 {
                if self.snd_nxt == self.snd_una && self.persist_deadline.is_none() {
                    self.persist_deadline = Some(ctx.now.saturating_add(self.rto));
                }
                break;
            }
            // Segments sent again and not yet acknowledged.
            let una = self.snd_una;
            let done = self.snd_nxt.wrapping_sub(una);
            let out = self
                .sent
                .partition_point(|x| x.end.wrapping_sub(una) <= done)
                .max(usize::from(done > 0));
            if out >= window {
                break;
            }
            let Some(end) = self.resend_from(ctx, self.snd_nxt, eff_mss, false) else {
                break;
            };
            self.snd_nxt = end;
            self.arm_retx(ctx);
            sent_any = true;
        }
        sent_any
    }

    /// Whether the FIN goes out on the segment of `n` data bytes about to leave from
    /// `snd_nxt`, which is the last of the queued data when `last`.
    fn fin_rides(&self, ctx: &Ctx<'_>, n: usize, last: bool) -> bool {
        last && self.fin_queued
            && ctx.persona.tcp.connection.fin_on_last_data
            // The window takes the FIN behind the data.
            && u32::try_from(n).is_ok_and(|n| {
                self.snd_nxt
                    .wrapping_sub(self.snd_una)
                    .saturating_add(n)
                    < self.snd_wnd
            })
    }

    /// Counts a segment of `n` data bytes, with the FIN when `fin`, that left from
    /// `snd_nxt`.
    fn advance_snd(&mut self, ctx: &Ctx<'_>, n: usize, fin: bool) {
        let n = u32::try_from(n).unwrap_or(0);
        self.snd_nxt = self.snd_nxt.wrapping_add(n).wrapping_add(u32::from(fin));
        if seq_gt(self.snd_nxt, self.snd_max) {
            let fresh = self
                .snd_nxt
                .wrapping_sub(self.snd_max)
                .saturating_sub(u32::from(fin));
            self.bytes_out = self.bytes_out.saturating_add(u64::from(fresh));
            self.snd_max = self.snd_nxt;
            if ctx.persona.tcp.connection.retransmit_as_sent {
                let segment = Sent {
                    end: self.snd_nxt,
                    fin,
                };
                if self.sent.len() < MAX_SENT_SEGS {
                    self.sent.push_back(segment);
                } else if let Some(last) = self.sent.back_mut() {
                    *last = segment;
                }
            }
        }
        if fin {
            match self.state {
                TcpState::Established => self.state = TcpState::FinWait1,
                TcpState::CloseWait => self.state = TcpState::LastAck,
                _ => {}
            }
        }
    }

    /// Sends the next unsent segment as a probe. False when there is none that may go.
    fn probe_with_new_data(&mut self, ctx: &mut Ctx<'_>) -> bool {
        if self.snd_nxt != self.snd_max || self.fin_sent() {
            return false;
        }
        let off = self.unsent_offset();
        let flight = self.snd_nxt.wrapping_sub(self.snd_una);
        let room = usize::try_from(self.snd_wnd.saturating_sub(flight)).unwrap_or(0);
        let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len).max(1);
        let n = self.send_buf.len().saturating_sub(off).min(eff_mss);
        if n == 0 || n > room {
            return false;
        }
        let payload: Vec<u8> = self.send_buf.range(off..off + n).copied().collect();
        let seq = self.snd_nxt;
        let end = seq.wrapping_add(u32::try_from(n).unwrap_or(0));
        let mut flags = TcpFlags::ACK;
        let last = off + n == self.send_buf.len();
        if self.push_flag(ctx, seq, end, n, eff_mss, last) {
            flags |= TcpFlags::PSH;
        }
        let fin = self.fin_rides(ctx, n, last);
        if fin {
            flags |= TcpFlags::FIN;
        }
        self.push_seg(ctx, seq, flags, payload);
        self.advance_snd(ctx, n, fin);
        // New data leaves the segment being timed unambiguous (Karn), so its sample stays.
        true
    }

    fn restart_keepalive(&mut self, ctx: &Ctx<'_>) {
        self.ka_probes = 0;
        self.keepalive_deadline = match ctx.persona.tcp.connection.keepalive {
            Some(k) if matches!(self.state, TcpState::Established | TcpState::CloseWait) => {
                Some(ctx.now.saturating_add(Ctx::ms(k.idle_ms)))
            }
            _ => None,
        };
    }

    // -----------------------------------------------------------------------------------------
    // Input
    // -----------------------------------------------------------------------------------------

    /// Processes a segment addressed to this connection.
    pub(crate) fn on_segment(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) -> Outcome {
        match self.state {
            TcpState::Closed => Outcome::Done,
            TcpState::SynSent => self.on_syn_sent(ctx, seg),
            _ => {
                let out = self.on_synchronised(ctx, seg);
                if self.state != TcpState::Closed {
                    self.output(ctx);
                }
                out
            }
        }
    }

    fn on_syn_sent(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) -> Outcome {
        if seg.has(TcpFlags::ACK) && (seq_le(seg.ack, self.iss) || seq_gt(seg.ack, self.snd_max)) {
            if seg.has(TcpFlags::RST) {
                return Outcome::Done;
            }
            return Outcome::StatelessReply(ProbeClass::Ack);
        }
        if seg.has(TcpFlags::RST) {
            if seg.has(TcpFlags::ACK) {
                self.close(CloseReason::ResetByPeer);
            }
            return Outcome::Done;
        }
        if !seg.has(TcpFlags::SYN) {
            return Outcome::Done;
        }
        let p = ctx.persona;
        let v = &p.tcp.syn_validation;
        self.irs = seg.seq;
        self.rcv_nxt = seg.seq.wrapping_add(1);
        self.rcv_adv = self.rcv_nxt.wrapping_add(u32::from(self.syn_ack_window));
        let o = seg.opts;
        self.ts_ok = self.our_syn.timestamp && o.timestamp.is_some();
        self.sack_ok = self.our_syn.sack_permitted && o.sack_permitted;
        if self.our_syn.window_scale.is_some()
            && let Some(ws) = o.window_scale
        {
            self.snd_wscale = ws.min(v.max_window_scale);
            self.rcv_wscale = p.tcp.syn_ack.window_scale;
        }
        if self.ts_ok {
            self.ts_recent = o.timestamp.map(|t| t.0).unwrap_or(0);
        }
        self.snd_mss = v
            .offered_mss(o.mss)
            .unwrap_or_else(|| p.default_peer_mss(self.remote.ip()))
            .max(v.min_peer_mss)
            .min(self.own_mss)
            .max(1);
        self.ecn_ok = self.our_syn.ecn_setup && seg.has(TcpFlags::ECE);
        self.set_send_window_unscaled(seg.window);
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = seg.ack;
        self.init_cwnd(p);
        self.measure_seg_options(ctx);
        if seg.has(TcpFlags::ACK) {
            self.sample_handshake(ctx);
        }
        self.hs_tries = 0;
        if seg.has(TcpFlags::ACK) {
            self.snd_una = seg.ack;
            self.retx_deadline = None;
            self.retx_count = 0;
            self.state = TcpState::Established;
            self.just_established = true;
            self.restart_keepalive(ctx);
            self.mark();
            let nxt = self.snd_nxt;
            self.push_seg(ctx, nxt, TcpFlags::ACK, Vec::new());
            self.output(ctx);
        } else {
            // Simultaneous open.
            self.state = TcpState::SynReceived;
            self.syn_view = SynView {
                mss: v.offered_mss(o.mss),
                window_scale: o.window_scale,
                sack_permitted: o.sack_permitted,
                timestamp: o.timestamp.is_some(),
                ecn_setup: false,
            };
            self.syn_tsval = o.timestamp.map(|t| t.0).unwrap_or(0);
            let first = p
                .tcp
                .syn_ack
                .retransmit
                .timeouts_ms
                .first()
                .copied()
                .unwrap_or(1000);
            self.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(first)));
            let sa = self.syn_ack(ctx);
            ctx.out.push(sa);
        }
        Outcome::Done
    }

    /// Takes the window field of a segment after the handshake's SYNs.
    fn set_send_window(&mut self, field: u16) {
        self.snd_wnd = u32::from(field) << self.snd_wscale;
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
    }

    /// Takes the window field of a SYN, which is never scaled.
    fn set_send_window_unscaled(&mut self, field: u16) {
        self.snd_wnd = u32::from(field);
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
    }

    /// Payload bytes of one full segment when its options take `opt_len` bytes.
    fn segment_room(&self, persona: &NetPersona, opt_len: u16) -> usize {
        let mss = self.path_mss.map_or(self.snd_mss, |m| self.snd_mss.min(m));
        let mss = usize::from(mss.saturating_sub(opt_len).max(1));
        let Some(above) = persona.tcp.connection.half_window_segments_above else {
            return mss;
        };
        let largest = self.max_snd_wnd;
        let bound = if largest > above {
            largest / 2
        } else {
            largest
        };
        match usize::try_from(bound) {
            Ok(0) | Err(_) => mss,
            Ok(bound) => mss.min(bound),
        }
    }

    fn acceptable(&self, seg: &SegIn<'_>) -> bool {
        let len = seg.seg_len();
        let wnd = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let wnd = if (wnd as i32) < 0 { 0 } else { wnd };
        let in_window =
            |s: u32| seq_ge(s, self.rcv_nxt) && seq_lt(s, self.rcv_nxt.wrapping_add(wnd));
        match (len, wnd) {
            (0, 0) => seg.seq == self.rcv_nxt,
            (0, _) => in_window(seg.seq),
            (_, 0) => false,
            (_, _) => in_window(seg.seq) || in_window(seg.seq.wrapping_add(len).wrapping_sub(1)),
        }
    }

    /// Whether a segment that cannot be accepted may be answered now.
    fn may_answer_invalid(&mut self, ctx: &Ctx<'_>) -> bool {
        let interval = ctx.persona.tcp.connection.invalid_ack_interval_ms;
        if interval == 0 {
            return true;
        }
        let since = self.invalid_ack_at.map(|t| ctx.now.saturating_sub(t));
        if since.is_some_and(|d| d < Ctx::ms(interval)) {
            return false;
        }
        self.invalid_ack_at = Some(ctx.now);
        true
    }

    /// A challenge ACK for a half-open connection, which [`Conn::output`] never sends.
    fn ack_half_open(&mut self, ctx: &mut Ctx<'_>) {
        let seq = self.snd_nxt;
        self.push_seg(ctx, seq, TcpFlags::ACK, Vec::new());
    }

    /// Gives the acknowledgment just queued the DSCP of the segment it answers.
    fn echo_dscp(&self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>, half_open: Option<HalfOpenSpec>) {
        if half_open.is_some_and(|h| h.ack_echoes_dscp)
            && let Some(out) = ctx.out.last_mut()
        {
            out.tos = seg.tos & 0xfc;
        }
    }

    /// The segment echoes a timestamp no SYN-ACK of this connection carried.
    fn foreign_tsecr(&self, seg: &SegIn<'_>) -> bool {
        let (first, last) = self.synack_ts;
        self.ts_ok
            && seg.opts.timestamp.is_some_and(|(_, tsecr)| {
                tsecr != 0 && tsecr.wrapping_sub(first) > last.wrapping_sub(first)
            })
    }

    /// The right edge of what is held ahead of `rcv_nxt`, when SACK is in use.
    fn sack_edge(&self) -> Option<u32> {
        if !self.sack_ok {
            return None;
        }
        let end = self.held_ranges().iter().map(|r| r.1).max()?;
        Some(self.seq_of(end))
    }

    /// The sequence number of the stream offset `off` at or beyond `rcv_nxt`.
    fn seq_of(&self, off: u64) -> u32 {
        let d = off.saturating_sub(self.rcv_off);
        self.rcv_nxt
            .wrapping_add(u32::try_from(d).unwrap_or(u32::MAX))
    }

    /// The stream offset of a FIN waiting beyond a hole, when SACK blocks cover it.
    fn held_fin(&self) -> Option<u64> {
        let fin = self.rcv_fin_seq.filter(|fin| {
            seq_gt(*fin, self.rcv_nxt) && self.persona.tcp.connection.sack_covers_fin
        })?;
        Some(
            self.rcv_off
                .saturating_add(u64::from(fin.wrapping_sub(self.rcv_nxt))),
        )
    }

    /// The ranges of stream offsets held ahead of a hole, ascending: data, and a FIN, which
    /// takes one offset.
    fn held_ranges(&self) -> Vec<(u64, u64)> {
        let mut ranges = self.reasm.ranges();
        if let Some(fin) = self.held_fin() {
            let at = ranges.partition_point(|r| r.1 < fin);
            match ranges.get_mut(at) {
                Some(r) if r.1 == fin => r.1 = fin.saturating_add(1),
                Some(r) if r.0 <= fin => {}
                _ => ranges.insert(at, (fin, fin.saturating_add(1))),
            }
        }
        ranges
    }

    /// A segment outside the window or failing PAWS, not an RST.
    fn unacceptable(
        &mut self,
        ctx: &mut Ctx<'_>,
        seg: &SegIn<'_>,
        half_open: Option<HalfOpenSpec>,
        good_ack: bool,
    ) -> Outcome {
        // Data and a FIN are always answered; a segment that takes no sequence number, and a
        // SYN, only so often.
        let limited = (seg.seg_len() == 0 || seg.has(TcpFlags::SYN))
            && !(half_open.is_some_and(|h| h.ack_unacceptable)
                && seg.has(TcpFlags::ACK)
                && !good_ack);
        if limited && !self.may_answer_invalid(ctx) {
            return Outcome::Done;
        }
        if !half_open.is_some_and(|h| h.ack_unacceptable) {
            // Half-open, this acknowledgment is never sent.
            self.ack_now = true;
        } else if seg.has(TcpFlags::ACK) && !good_ack {
            return Outcome::StatelessReply(ProbeClass::Ack);
        } else {
            self.ack_half_open(ctx);
            self.echo_dscp(ctx, seg, half_open);
        }
        Outcome::Done
    }

    /// Takes the timestamp of a segment to echo when it starts no later than what was last
    /// acknowledged (RFC 7323 §4.3): a delayed acknowledgment echoes the first segment it
    /// covers.
    fn note_timestamp(&mut self, seg: &SegIn<'_>) {
        if self.ts_ok
            && let Some((tsval, _)) = seg.opts.timestamp
            && seq_le(seg.seq, self.ack_sent)
            && seq_ge(tsval, self.ts_recent)
        {
            self.ts_recent = tsval;
        }
    }

    /// Whether `seg` acknowledges something no segment of this connection could.
    fn too_old(&self, ack: u32, limit: OldAckLimit) -> bool {
        let window = match limit {
            OldAckLimit::None => return false,
            OldAckLimit::MaxWindow => self.max_snd_wnd,
            OldAckLimit::MaxWindowAcked => self
                .max_snd_wnd
                .min(u32::try_from(self.bytes_acked).unwrap_or(u32::MAX)),
        };
        seq_lt(ack, self.snd_una.wrapping_sub(window))
    }

    fn on_synchronised(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) -> Outcome {
        let p = ctx.persona;
        let c = &p.tcp.connection;
        // The replies of a half-open connection that wait for a handshake to complete.
        let half_open =
            (self.state == TcpState::SynReceived && self.passive).then_some(c.half_open);
        let good_ack = seq_gt(seg.ack, self.snd_una) && seq_le(seg.ack, self.snd_max);
        // A retransmitted SYN while half-open: retransmit the SYN-ACK.
        if self.state == TcpState::SynReceived
            && seg.has(TcpFlags::SYN)
            && !seg.has(TcpFlags::ACK)
            && seg.seq == self.irs
        {
            if self.may_answer_invalid(ctx) {
                self.resend_syn_ack(ctx);
                // A stack that limits these answers also restarts its timer from them.
                if c.invalid_ack_interval_ms > 0 {
                    let wait = p.tcp.syn_ack.retransmit.timeouts_ms.get(self.hs_tries);
                    self.retx_deadline = wait
                        .map(|w| ctx.now.saturating_add(Ctx::ms(*w)))
                        .or(self.retx_deadline);
                }
            }
            return Outcome::Done;
        }
        let old_timestamp = self.ts_ok
            && seg
                .opts
                .timestamp
                .is_some_and(|(tsval, _)| seq_lt(tsval, self.ts_recent));
        // A half-open connection that judges as a listener does: the acknowledgment number
        // first, then the timestamps, whatever the flags, and only then resets and SYNs.
        if let Some(h) = half_open.filter(|h| h.ack_number_first) {
            if seg.has(TcpFlags::ACK) && !good_ack {
                // The connection stays; a reset is never answered.
                return if seg.has(TcpFlags::RST) {
                    Outcome::Done
                } else {
                    Outcome::StatelessReply(ProbeClass::Ack)
                };
            }
            if old_timestamp || (h.check_tsecr && self.foreign_tsecr(seg)) {
                return if seg.has(TcpFlags::RST) {
                    Outcome::Done
                } else {
                    self.unacceptable(ctx, seg, half_open, good_ack)
                };
            }
        }
        // PAWS (RFC 7323 §5).
        if old_timestamp && !seg.has(TcpFlags::RST) {
            return self.unacceptable(ctx, seg, half_open, good_ack);
        }
        if !self.acceptable(seg) {
            if seg.has(TcpFlags::RST) {
                if c.reset_after_peer_fin
                    && seg.seq == self.rcv_nxt.wrapping_sub(1)
                    && matches!(
                        self.state,
                        TcpState::CloseWait | TcpState::Closing | TcpState::LastAck
                    )
                {
                    self.close(CloseReason::ResetByPeer);
                }
                return Outcome::Done;
            }
            if self.state == TcpState::SynReceived
                && seg.has(TcpFlags::ACK)
                && !half_open.is_some_and(|h| h.ack_unacceptable)
            {
                return Outcome::StatelessReply(ProbeClass::Ack);
            }
            let fin = c.sack_covers_fin
                && seg.has(TcpFlags::FIN)
                && self.fin_rcvd
                && self.state != TcpState::TimeWait;
            self.note_duplicate(ctx, seg.seq, seg.payload.len() + usize::from(fin));
            // A CWR on data that was last acknowledged and arrives again still counts.
            if ctx.persona.tcp.syn_ack.ecn.cwr_on_repeated_data
                && half_open.is_none()
                && self.state != TcpState::TimeWait
                && seg.has(TcpFlags::ACK)
                && seg.has(TcpFlags::CWR)
                && !seg.has(TcpFlags::SYN)
                && !seg.payload.is_empty()
                && seq_ge(seg.seq.wrapping_add(seg.seg_len()), self.ack_sent)
            {
                self.congestion_seen = false;
            }
            // What was last acknowledged and arrives again is echoed from now on.
            if c.ts_recent_from_duplicates
                && half_open.is_none()
                && self.state != TcpState::TimeWait
                && seg.has(TcpFlags::ACK)
                && !seg.has(TcpFlags::SYN)
                && seg.seg_len() > 0
                && seq_ge(seg.seq.wrapping_add(seg.seg_len()), self.ack_sent)
            {
                self.note_timestamp(seg);
            }
            return self.unacceptable(ctx, seg, half_open, good_ack);
        }
        if seg.has(TcpFlags::RST) {
            if seg.seq != self.rcv_nxt
                && self.state == TcpState::TimeWait
                && c.silent_rst_in_time_wait
            {
                return Outcome::Done;
            }
            // A half-open connection that any reset inside the window removes.
            let removes = self.state == TcpState::SynReceived
                && self.passive
                && half_open.is_some_and(|h| h.reset_on_rst);
            let at_edge = c.reset_at_sack_edge && self.sack_edge() == Some(seg.seq);
            if removes || seg.seq == self.rcv_nxt || at_edge || !c.challenge_ack {
                if self.state == TcpState::SynReceived && self.passive {
                    self.close(CloseReason::ResetByPeer);
                    return Outcome::Done;
                }
                self.close(CloseReason::ResetByPeer);
            } else if half_open.is_some_and(|h| h.challenge_rst) {
                if self.may_answer_invalid(ctx) {
                    self.ack_half_open(ctx);
                    self.echo_dscp(ctx, seg, half_open);
                }
            } else {
                self.ack_now = self.may_answer_invalid(ctx) || self.ack_now;
            }
            return Outcome::Done;
        }
        if seg.has(TcpFlags::SYN) {
            if seg.seq != self.irs && half_open.is_some_and(|h| h.reset_on_syn) {
                self.close(CloseReason::Aborted);
                return Outcome::StatelessReply(if seg.has(TcpFlags::ACK) {
                    ProbeClass::Ack
                } else {
                    ProbeClass::Syn
                });
            }
            if c.challenge_ack {
                self.ack_now = self.may_answer_invalid(ctx) || self.ack_now;
            } else {
                let rst = self.reset_segment(ctx);
                ctx.out.push(rst);
                self.close(CloseReason::ResetByPeer);
            }
            return Outcome::Done;
        }
        if !seg.has(TcpFlags::ACK) {
            return Outcome::Done;
        }
        self.note_congestion(ctx, seg);
        self.restart_keepalive(ctx);
        if self.state == TcpState::SynReceived {
            if half_open.is_some_and(|h| h.check_tsecr) && self.foreign_tsecr(seg) {
                if self.may_answer_invalid(ctx) {
                    self.ack_half_open(ctx);
                    self.echo_dscp(ctx, seg, half_open);
                }
                return Outcome::Done;
            }
            if seq_gt(seg.ack, self.snd_una) && seq_le(seg.ack, self.snd_max) {
                self.snd_una = self.iss.wrapping_add(1);
                self.retx_deadline = None;
                self.retx_count = 0;
                self.sample_handshake(ctx);
                self.hs_tries = 0;
                self.state = TcpState::Established;
                self.just_established = true;
                self.set_send_window(seg.window);
                self.snd_wl1 = seg.seq;
                self.snd_wl2 = seg.ack;
                // What the SYN-ACK acknowledged.
                self.ack_sent = self.rcv_nxt;
                self.restart_keepalive(ctx);
                self.mark();
                if !self.syn_data.is_empty() {
                    let held = std::mem::take(&mut self.syn_data);
                    let at = self.rcv_nxt;
                    self.accept_data(ctx, at, &held, false);
                    self.ack_now = true;
                }
            } else {
                return Outcome::StatelessReply(ProbeClass::Ack);
            }
        }
        self.note_timestamp(seg);
        let unsent = seq_gt(seg.ack, self.snd_max);
        if unsent && c.ignore_unsent_ack {
            return Outcome::Done;
        }
        if unsent || self.too_old(seg.ack, c.old_ack_limit) {
            self.ack_now = self.may_answer_invalid(ctx) || self.ack_now;
            return Outcome::Done;
        }
        self.process_ack(ctx, seg);
        if self.state == TcpState::Closed {
            return Outcome::Done;
        }
        self.process_data(ctx, seg)
    }

    /// The receiving half of ECN: a CWR ends the echo of an earlier mark, a marked segment
    /// with data starts one and is acknowledged at once. A mark on a bare segment says
    /// nothing (Linux).
    fn note_congestion(&mut self, ctx: &Ctx<'_>, seg: &SegIn<'_>) {
        if !self.ecn_ok || !ctx.persona.tcp.syn_ack.ecn.echo_congestion {
            return;
        }
        if seg.has(TcpFlags::CWR) {
            self.congestion_seen = false;
        }
        if seg.ce && !seg.payload.is_empty() {
            self.congestion_seen = true;
            self.ack_now = true;
        }
    }

    /// The sending half: an ECE cuts the window, once per window of data.
    fn answer_echo(&mut self, ctx: &Ctx<'_>, seg: &SegIn<'_>) {
        let una = if seq_gt(seg.ack, self.snd_una) {
            seg.ack
        } else {
            self.snd_una
        };
        if self.echo_until.is_some_and(|u| seq_gt(una, u)) {
            self.echo_until = None;
        }
        let Some(percent) = ctx.persona.tcp.syn_ack.ecn.window_on_echo_percent else {
            return;
        };
        if !self.ecn_ok || !seg.has(TcpFlags::ECE) || self.echo_until.is_some() || self.in_recovery
        {
            return;
        }
        // In whole segments, as the window is counted in them.
        let mss = u32::from(self.snd_mss).max(1);
        let cut = u64::from(self.cwnd / mss) * u64::from(percent) / 100;
        self.ssthresh = u32::try_from(cut)
            .unwrap_or(u32::MAX)
            .max(2)
            .saturating_mul(mss);
        self.cwnd = self.ssthresh;
        self.ca_credit = 0;
        self.cwr_due = true;
        self.echo_until = Some(self.snd_max);
    }

    fn process_ack(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) {
        let p = ctx.persona;
        if !self.app_closed || seg.window != 0 {
            self.persist_unanswered = 0;
        }
        let sack_rec = p.tcp.connection.sack_recovery && self.sack_ok;
        let advanced = seq_gt(seg.ack, self.snd_una);
        let new_sack = sack_rec
            && !seg.opts.sack_blocks.is_empty()
            && self.note_sack(&seg.opts.sack_blocks, ctx.max_sack_ranges);
        // Data newly reported as received is progress: a round-trip sample, taken from the
        // send time of the timed segment (the rest of its flight left no earlier), and the
        // retransmission timer starts again.
        if new_sack && !advanced && self.retx_count == 0 {
            if let Some(sent) = self.flight_sent {
                self.rtt_sample(ctx, ctx.now.saturating_sub(sent));
            }
            if self.retx_deadline.is_some() && !self.probe_armed {
                self.retx_deadline = Some(ctx.now.saturating_add(self.rto));
            }
        }
        self.answer_echo(ctx, seg);
        if seq_gt(seg.ack, self.snd_una) {
            if self.probe_end.is_some_and(|end| seq_le(end, seg.ack)) {
                self.probe_end = None;
            }
            let acked = seg.ack.wrapping_sub(self.snd_una);
            let acked_usize = usize::try_from(acked).unwrap_or(usize::MAX);
            let data_acked = acked_usize.min(self.send_buf.len());
            self.send_buf.drain(..data_acked);
            if acked_usize > data_acked && self.fin_queued {
                self.fin_acked = true;
            }
            self.snd_una = seg.ack;
            while self.push_ends.front().is_some_and(|e| seq_le(*e, seg.ack)) {
                self.push_ends.pop_front();
            }
            while self.sent.front().is_some_and(|x| seq_le(x.end, seg.ack)) {
                self.sent.pop_front();
            }
            self.bytes_acked = self.bytes_acked.saturating_add(u64::from(acked));
            if seq_lt(self.snd_nxt, self.snd_una) {
                self.snd_nxt = self.snd_una;
            }
            self.dupacks = 0;
            self.flight_sent = None;
            if let Some((probe, sent)) = self.rtt_probe
                && seq_gt(seg.ack, probe)
            {
                self.rtt_sample(ctx, ctx.now.saturating_sub(sent));
                self.rtt_probe = None;
            }
            let mss = u32::from(self.snd_mss);
            // The congestion window is held at its reduced value during recovery, and while
            // an ECE is being answered.
            if self.in_recovery || self.echo_until.is_some_and(|u| seq_le(self.snd_una, u)) {
            } else {
                let segment = self.segment_room(p, self.seg_opt_len);
                let segment = u32::try_from(segment).unwrap_or(u32::MAX);
                self.grow_cwnd(acked, segment, p.tcp.connection.window_grows_by_acked);
            }
            self.cwnd = self.cwnd.min(1 << 30);
            self.retx_count = 0;
            self.retx_deadline = None;
            if self.snd_una != self.snd_max {
                self.arm_retx(ctx);
            }
            if data_acked > 0 {
                self.mark();
            }
            if let Some(up) = self.snd_up
                && seq_ge(self.snd_una, up)
            {
                self.snd_up = None;
            }
            let una = self.snd_una;
            self.sacked.retain(|r| seq_gt(r.1, una));
            for r in &mut self.sacked {
                if seq_lt(r.0, una) {
                    r.0 = una;
                }
            }
            if self.in_recovery && self.undo_recovery(seg) {
            } else if self.in_recovery {
                if seq_ge(seg.ack, self.recover) {
                    self.in_recovery = false;
                    self.undo = None;
                    if !sack_rec {
                        // RFC 6582 §3.2 step 3: deflate without a burst.
                        let flight = self.snd_max.wrapping_sub(self.snd_una).max(mss);
                        self.cwnd = self.ssthresh.min(flight.saturating_add(mss));
                    }
                } else if sack_rec {
                    self.retransmit_hole(ctx);
                } else {
                    // A partial acknowledgment: the next segment is missing too.
                    let back = if acked >= mss { mss } else { 0 };
                    self.cwnd = self
                        .cwnd
                        .saturating_sub(acked)
                        .saturating_add(back)
                        .max(mss);
                    self.retransmit_first(ctx);
                }
            }
            // Keeps the recovery point from falling half a sequence space behind.
            if !self.in_recovery && seq_gt(self.snd_una, self.recover) {
                self.recover = self.snd_una;
            }
        } else if seg.ack == self.snd_una
            && self.snd_una != self.snd_max
            // RFC 6675 §2: an ACK reporting newly SACKed data counts whatever else it
            // carries (receivers move their window while segments are missing). Without
            // SACK, the RFC 5681 §2 definition applies.
            && (new_sack
                || (seg.payload.is_empty()
                    && !seg.has(TcpFlags::FIN)
                    && u32::from(seg.window) << self.snd_wscale == self.snd_wnd))
        {
            self.on_duplicate_ack(ctx, sack_rec);
        }
        if seg.ack == self.snd_una
            && (advanced
                || seq_lt(self.snd_wl1, seg.seq)
                || (self.snd_wl1 == seg.seq && seq_le(self.snd_wl2, seg.ack)))
        {
            self.set_send_window(seg.window);
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
            if self.window_holds(ctx.persona) {
                // The wait starts again, as long as it had become.
                self.persist_deadline = Some(ctx.now.saturating_add(self.probe_wait(ctx.persona)));
            } else if self.snd_wnd > 0 {
                self.persist_deadline = None;
                self.persist_shift = 0;
            }
        }
        let c = &p.tcp.connection;
        if self.fin_acked {
            match self.state {
                TcpState::FinWait1 => {
                    self.state = TcpState::FinWait2;
                    self.fin_with_fin_ack = seg.has(TcpFlags::FIN);
                    self.retx_deadline = None;
                    if self.app_closed {
                        self.state_deadline =
                            Some(ctx.now.saturating_add(Ctx::ms(c.fin_wait2_timeout_ms)));
                    }
                    self.mark();
                }
                TcpState::Closing => self.enter_time_wait(ctx),
                TcpState::LastAck => self.close(CloseReason::Normal),
                _ => {}
            }
        }
    }

    /// Slow start and congestion avoidance (RFC 5681 §3.1). With `by_acked` both count the
    /// segments the acknowledgment covers, of `segment` data bytes each, as the window is
    /// counted in segments; without, each acknowledgment counts once.
    fn grow_cwnd(&mut self, acked: u32, segment: u32, by_acked: bool) {
        let mss = u32::from(self.snd_mss).max(1);
        if !by_acked {
            let inc = if self.cwnd < self.ssthresh {
                acked.min(mss)
            } else {
                (mss.saturating_mul(mss) / self.cwnd.max(1)).max(1)
            };
            self.cwnd = self.cwnd.saturating_add(inc);
            return;
        }
        let mut segments = acked.div_ceil(segment.max(1));
        if self.cwnd < self.ssthresh {
            let below = self.ssthresh.saturating_sub(self.cwnd).div_ceil(mss);
            let step = segments.min(below);
            self.cwnd = self.cwnd.saturating_add(step.saturating_mul(mss));
            segments = segments.saturating_sub(step);
        }
        // One segment for every window's worth acknowledged.
        let window = (self.cwnd / mss).max(1);
        self.ca_credit = self.ca_credit.saturating_add(segments);
        let whole = self.ca_credit / window;
        self.ca_credit %= window;
        self.cwnd = self.cwnd.saturating_add(whole.saturating_mul(mss));
    }

    /// The echoed timestamp says the acknowledged data left before it was retransmitted:
    /// the recovery was not needed, and the window is what it was (RFC 3522 §3).
    fn undo_recovery(&mut self, seg: &SegIn<'_>) -> bool {
        let (Some(undo), Some((_, echo))) = (self.undo, seg.opts.timestamp) else {
            return false;
        };
        if !self.ts_ok || echo == 0 || !seq_lt(echo, undo.sent) {
            return false;
        }
        self.undo = None;
        self.in_recovery = false;
        self.cwnd = self.cwnd.max(undo.cwnd);
        self.ssthresh = self.ssthresh.max(undo.ssthresh);
        true
    }

    /// A Packet Too Big about the segment starting at `seq`: lowers the send MSS to `mss`
    /// and resends what is in flight. Ignored unless `seq` is in flight (RFC 5927 §7.2).
    pub(crate) fn path_mtu(&mut self, ctx: &mut Ctx<'_>, seq: u32, mss: u16) {
        if !self.in_flight(seq) || mss >= self.snd_mss {
            return;
        }
        self.snd_mss = mss;
        self.snd_nxt = self.snd_una;
        self.rtt_probe = None;
        self.output(ctx);
    }

    /// Whether a segment starting at `seq` is in flight.
    pub(crate) fn in_flight(&self, seq: u32) -> bool {
        self.can_send_state() && seq_ge(seq, self.snd_una) && seq_lt(seq, self.snd_max)
    }

    /// Whether an ICMP error quoting `seq` is believed; with `next`, also one about the byte
    /// that would be sent next.
    pub(crate) fn quotable(&self, seq: u32, next: bool) -> bool {
        self.in_flight(seq) || (next && self.can_send_state() && seq == self.snd_max)
    }

    /// Sends what is in flight again, in segments the path now takes (RFC 1191 §6.4), unless
    /// the path takes the segments sent so far.
    pub(crate) fn resend_for_path(&mut self, ctx: &mut Ctx<'_>) {
        if self.path_mss.is_none_or(|m| m >= self.snd_mss) {
            return;
        }
        self.snd_nxt = self.snd_una;
        self.rtt_probe = None;
        self.output(ctx);
    }

    /// Fast retransmit (RFC 5681 §3.2) and, with SACK, loss recovery (RFC 6675 §5).
    fn on_duplicate_ack(&mut self, ctx: &mut Ctx<'_>, sack_rec: bool) {
        self.dupacks = self.dupacks.saturating_add(1);
        let mss = u32::from(self.snd_mss);
        if self.in_recovery {
            if sack_rec {
                self.retransmit_hole(ctx);
            } else {
                // Each duplicate says one more segment has left the network.
                self.cwnd = self.cwnd.saturating_add(mss).min(1 << 30);
                self.output(ctx);
            }
            return;
        }
        let lost = if sack_rec {
            // RFC 6675 IsLost(): three duplicates, or more than two segments SACKed above
            // the hole when some of the duplicates were lost.
            self.dupacks >= 3 || self.sacked_bytes() > mss.saturating_mul(2)
        } else {
            self.dupacks == 3
        };
        // Nothing below the recovery point of an earlier recovery or timeout starts a new one.
        if !lost || !seq_ge(self.snd_una, self.recover) {
            return;
        }
        let flight = self.snd_max.wrapping_sub(self.snd_una);
        self.undo = ctx
            .persona
            .tcp
            .connection
            .undo_spurious_recovery
            .then(|| Undo {
                sent: self.tsval(ctx),
                cwnd: self.cwnd,
                ssthresh: self.ssthresh,
            });
        self.ssthresh = (flight / 2).max(mss.saturating_mul(2));
        self.ca_credit = 0;
        self.cwnd = self.ssthresh;
        self.recover = self.snd_max;
        self.retransmit_first(ctx);
        // The timer starts again with the retransmission.
        self.probe_armed = false;
        self.retx_deadline = Some(ctx.now.saturating_add(self.rto));
        let newreno = !sack_rec && ctx.persona.tcp.connection.newreno;
        if newreno {
            // The three segments whose duplicates started it have left the network.
            self.cwnd = self.ssthresh.saturating_add(mss.saturating_mul(3));
            self.output(ctx);
        }
        self.in_recovery = sack_rec || newreno;
    }

    fn sacked_bytes(&self) -> u32 {
        self.sacked
            .iter()
            .fold(0, |n, r| n.saturating_add(r.1.wrapping_sub(r.0)))
    }

    /// Records the urgent pointer of a segment (RFC 9293 §3.8.5, RFC 6093).
    fn note_urgent(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) {
        if !seg.has(TcpFlags::URG) {
            return;
        }
        if !self.urg_reported {
            self.urg_reported = true;
            ctx.anomalies.push(AnomalyKind::UrgentData);
        }
        let up = u32::from(seg.urgent);
        let urgent = ctx.persona.tcp.connection.urgent;
        let last = match urgent.pointer {
            UrgentPointer::AfterLast if up == 0 && urgent.zero_is_first => seg.seq,
            UrgentPointer::AfterLast if up == 0 => return,
            UrgentPointer::AfterLast => seg.seq.wrapping_add(up).wrapping_sub(1),
            UrgentPointer::AtLast => seg.seq.wrapping_add(up),
        };
        if seq_lt(last, self.rcv_nxt) {
            return;
        }
        let ahead = u64::from(last.wrapping_sub(self.rcv_nxt));
        if ahead >= u64::try_from(self.rcv_cap).unwrap_or(u64::MAX) {
            return;
        }
        let off = self.rcv_off.saturating_add(ahead);
        if self.rcv_urg_off.is_none_or(|o| off > o) {
            self.rcv_urg_off = Some(off);
        }
    }

    fn process_data(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) -> Outcome {
        let receiving = matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        );
        let c = &ctx.persona.tcp.connection;
        let len = u32::try_from(seg.payload.len()).unwrap_or(u32::MAX);
        if receiving
            && self.app_closed
            && !self.fin_rcvd
            && c.data_after_close == DataAfterClose::Reset
            && len > 0
            && seq_gt(seg.seq.wrapping_add(len), self.rcv_nxt)
        {
            let flow = self.flow();
            self.close(CloseReason::Aborted);
            return Outcome::ClosingReply(ProbeClass::Ack, flow);
        }
        // Nothing may follow the peer's FIN.
        if matches!(
            self.state,
            TcpState::CloseWait | TcpState::Closing | TcpState::LastAck
        ) {
            if c.ignore_data_after_fin && seq_ge(seg.seq, self.rcv_nxt) {
                return Outcome::Done;
            }
            // Data that begins before the FIN and runs past it can only be a broken or
            // hostile peer: it is treated as data for a closed connection.
            if c.data_after_close == DataAfterClose::Reset
                && len > 0
                && seq_lt(seg.seq, self.rcv_nxt)
                && seq_gt(seg.seq.wrapping_add(len), self.rcv_nxt)
            {
                let flow = self.flow();
                self.close(CloseReason::Aborted);
                return Outcome::ClosingReply(ProbeClass::Ack, flow);
            }
        }
        if receiving {
            self.note_urgent(ctx, seg);
        }
        if !seg.payload.is_empty() {
            if receiving {
                self.accept_data(ctx, seg.seq, seg.payload, seg.has(TcpFlags::PSH));
            } else {
                self.ack_now = true;
            }
        }
        if seg.has(TcpFlags::FIN) {
            let fin_seq = seg
                .seq
                .wrapping_add(u32::try_from(seg.payload.len()).unwrap_or(0));
            if self.fin_rcvd {
                // Retransmitted FIN.
                self.ack_now = true;
                let c = &ctx.persona.tcp.connection;
                if c.sack_covers_fin
                    && c.dsack
                    && self.state != TcpState::TimeWait
                    && seq_lt(fin_seq, self.rcv_nxt)
                {
                    self.dsack = Some((seg.seq, fin_seq.wrapping_add(1)));
                }
                if self.state == TcpState::TimeWait {
                    self.enter_time_wait(ctx);
                }
            } else if seq_ge(fin_seq, self.rcv_nxt) {
                let again = self.rcv_fin_seq == Some(fin_seq);
                self.rcv_fin_seq = Some(fin_seq);
                self.ack_now = true;
                let c = &ctx.persona.tcp.connection;
                if let Some(off) = self.held_fin() {
                    // Held already: the FIN is a duplicate, after the data sent with it.
                    if again && c.dsack {
                        match self.dsack {
                            Some((from, to)) if to == fin_seq => {
                                self.dsack = Some((from, fin_seq.wrapping_add(1)));
                            }
                            None => self.dsack = Some((fin_seq, fin_seq.wrapping_add(1))),
                            Some(_) => {}
                        }
                    }
                    // A bare FIN is the most recent arrival itself.
                    if seg.payload.is_empty() {
                        self.sack_recent.retain(|x| *x != off);
                        self.sack_recent.push_front(off);
                        self.sack_recent.truncate(4);
                    }
                }
            }
        }
        self.check_fin(ctx);
        Outcome::Done
    }

    /// Remembers data that arrived again, for the duplicate report of the next ACK.
    fn note_duplicate(&mut self, ctx: &Ctx<'_>, seq: u32, len: usize) {
        if !ctx.persona.tcp.connection.dsack || len == 0 {
            return;
        }
        let end = seq.wrapping_add(u32::try_from(len).unwrap_or(0));
        if seq_lt(seq, self.rcv_nxt) {
            let end = if seq_lt(end, self.rcv_nxt) {
                end
            } else {
                self.rcv_nxt
            };
            self.dsack = Some((seq, end));
        }
    }

    fn accept_data(&mut self, ctx: &mut Ctx<'_>, seq: u32, payload: &[u8], push: bool) {
        let c = &ctx.persona.tcp.connection;
        // Idle for longer than a timeout: the peer may be in slow start again.
        if c.quick_acks > 0
            && self
                .last_data_at
                .is_some_and(|t| ctx.now.saturating_sub(t) > self.rto)
        {
            self.quick_left = c.quick_acks;
        }
        self.last_data_at = Some(ctx.now);
        // Only a segment shorter than the peer's full one says that it has no more to send.
        let short = payload.len() < self.rcv_mss;
        self.rcv_mss = self.rcv_mss.max(payload.len());
        let delta = seq.wrapping_sub(self.rcv_nxt) as i32;
        let (start, data) = if delta < 0 {
            self.note_duplicate(ctx, seq, payload.len());
            let skip = usize::try_from(delta.unsigned_abs()).unwrap_or(usize::MAX);
            match payload.get(skip..) {
                Some(d) if !d.is_empty() => (0u32, d),
                _ => {
                    self.ack_now = true;
                    return;
                }
            }
        } else {
            (delta.unsigned_abs(), payload)
        };
        // Everything inside the advertised window is taken. Out-of-order bytes already held
        // lie inside it, so they do not reduce the room after `rcv_nxt`; together with the
        // unread bytes they stay within the buffer.
        let space = self.rcv_cap.saturating_sub(self.rcv_buf.len());
        let adv = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let adv = if (adv as i32) < 0 { 0 } else { adv };
        let slack = (1usize << self.rcv_wscale).saturating_sub(1);
        let limit = usize::try_from(adv)
            .unwrap_or(usize::MAX)
            .min(space.saturating_add(slack));
        let start_usize = usize::try_from(start).unwrap_or(usize::MAX);
        let room = limit.saturating_sub(start_usize);
        let take = if c.accept_straddling_window && room > 0 {
            data.len()
        } else {
            data.len().min(room)
        }
        .min(ctx.headroom);
        if take == 0 {
            self.ack_now = true;
            return;
        }
        // A full segment that is kept opens the window further: in order, and out of order
        // too where it can be reported (Linux grows on both).
        if let Some(g) = c.window_growth
            && !short
            && payload.len() >= usize::from(g.min_segment)
            && (seq == self.rcv_nxt || (self.sack_ok && seq_gt(seq, self.rcv_nxt)))
        {
            let gain = u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .saturating_mul(u32::from(g.per_segment));
            let ceiling = g.ceiling.max(self.rcv_limit);
            self.rcv_limit = self.rcv_limit.saturating_add(gain).min(ceiling);
            if g.quick_ack {
                self.quick_left = self.quick_left.max(1);
            }
        }
        let data = data.get(..take).unwrap_or(&[]);
        let off = self.rcv_off.saturating_add(u64::from(start));
        let first_held = self.reasm.first_offset();
        // Under a discarding policy the in-order head of a segment that runs into held bytes is
        // still taken: dropping the whole segment would stall the stream for good, since its
        // retransmissions overlap in the same way.
        let data = match first_held {
            Some(f) if start == 0 && f > off && c.reassembly.discards() => {
                let room = usize::try_from(f - off).unwrap_or(usize::MAX);
                data.get(..room).unwrap_or(data)
            }
            _ => data,
        };
        // What the segment repeats of the bytes held ahead of a hole: the first run of them
        // it overlaps (RFC 2883 §4.2).
        if c.dsack && self.sack_ok && self.dsack.is_none() && first_held.is_some() {
            let end = off.saturating_add(u64::try_from(data.len()).unwrap_or(0));
            let ranges = self.reasm.ranges();
            if let Some(r) = ranges.iter().find(|r| r.0 < end && r.1 > off) {
                self.dsack = Some((self.seq_of(r.0.max(off)), self.seq_of(r.1.min(end))));
            }
        }
        let take = data.len();
        let reaches_held =
            first_held.is_some_and(|f| off.saturating_add(u64::try_from(take).unwrap_or(0)) > f);
        if start == 0 && !reaches_held {
            // In order and clear of anything held: straight to the receive buffer.
            self.deliver(ctx, data);
            ctx.headroom = ctx.headroom.saturating_sub(data.len());
        } else {
            let policy = c.reassembly;
            let max = if start == 0 {
                // Consumed at once below.
                usize::MAX
            } else if policy.origin_free() {
                ctx.max_reasm_segs
            } else {
                ctx.max_reasm_segs.saturating_mul(4)
            };
            let before = self.reasm.bytes();
            let o = self.reasm.insert(off, data, max, ctx.headroom);
            if o.conflict {
                ctx.anomalies.push(AnomalyKind::SegmentConflict);
            }
            let grown = self.reasm.bytes().saturating_sub(before);
            ctx.headroom = ctx.headroom.saturating_sub(grown);
            if start == 0 && !o.stored {
                self.ack_now = true;
                return;
            }
            if start != 0 {
                if o.stored {
                    self.sack_recent.retain(|x| *x != off);
                    self.sack_recent.push_front(off);
                    self.sack_recent.truncate(4);
                }
                self.ack_now = true;
                return;
            }
        }
        while let Some(more) = self.reasm.take_from(self.rcv_off) {
            if more.is_empty() {
                break;
            }
            self.deliver(ctx, &more);
        }
        let rcv_off = self.rcv_off;
        self.sack_recent.retain(|x| *x >= rcv_off);
        self.mark();
        self.unacked_segs = self.unacked_segs.saturating_add(1);
        if self.unacked_segs >= c.ack_every_segments
            || !self.reasm.is_empty()
            || c.delayed_ack_ms == 0
            || (!self.interactive && self.quick_left > 0)
        {
            self.ack_now = true;
        } else {
            if push && short && c.ack_on_read && !self.interactive {
                self.ack_when_read = true;
            }
            if self.delack_deadline.is_none() {
                self.delack_deadline = Some(ctx.now.saturating_add(Ctx::ms(c.delayed_ack_ms)));
            }
        }
        if self.ack_now {
            self.quick_left = self.quick_left.saturating_sub(1);
        }
    }

    /// Appends in-order bytes to the receive buffer, taking the urgent byte out of the stream
    /// when the persona keeps urgent data out of band.
    fn deliver(&mut self, ctx: &Ctx<'_>, bytes: &[u8]) {
        let n = bytes.len();
        let start = self.rcv_off;
        let end = start.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        match self.rcv_urg_off {
            Some(u) if u < start => self.rcv_urg_off = None,
            Some(u) if u < end && ctx.persona.tcp.connection.urgent.out_of_band => {
                let i = usize::try_from(u - start).unwrap_or(0);
                self.rcv_buf.extend(bytes.get(..i).unwrap_or(&[]));
                self.oob = bytes.get(i).copied();
                if ctx.persona.tcp.connection.urgent.read_stops_at_mark {
                    self.urg_mark = Some(self.rcv_buf.len());
                }
                self.rcv_buf
                    .extend(bytes.get(i.saturating_add(1)..).unwrap_or(&[]));
                self.rcv_urg_off = None;
            }
            Some(u) if u < end => {
                self.rcv_buf.extend(bytes);
                self.rcv_urg_off = None;
            }
            _ => self.rcv_buf.extend(bytes),
        }
        self.advance_rcv(u32::try_from(n).unwrap_or(0));
    }

    fn advance_rcv(&mut self, n: u32) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(n);
        self.rcv_off = self.rcv_off.saturating_add(u64::from(n));
        self.bytes_in = self.bytes_in.saturating_add(u64::from(n));
    }

    fn check_fin(&mut self, ctx: &Ctx<'_>) {
        let c = &ctx.persona.tcp.connection;
        // The application is likely to close in answer: let its FIN carry the ACK.
        let wait = c.delay_fin_ack
            && c.delayed_ack_ms > 0
            && matches!(self.state, TcpState::SynReceived | TcpState::Established)
            && self.unacked_segs < c.ack_every_segments
            && self.reasm.is_empty();
        let Some(fs) = self.rcv_fin_seq else { return };
        if fs != self.rcv_nxt || self.fin_rcvd {
            return;
        }
        self.rcv_fin_seq = None;
        self.fin_rcvd = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.rcv_adv = self.rcv_adv.wrapping_add(1);
        if wait {
            self.ack_now = false;
            self.delack_deadline
                .get_or_insert(ctx.now.saturating_add(Ctx::ms(c.delayed_ack_ms)));
        } else {
            self.ack_now = true;
        }
        self.mark();
        match self.state {
            TcpState::SynReceived | TcpState::Established => {
                self.state = TcpState::CloseWait;
            }
            TcpState::FinWait1 => {
                if self.fin_acked {
                    self.enter_time_wait(ctx);
                } else {
                    self.state = TcpState::Closing;
                }
            }
            TcpState::FinWait2 => {
                // Linux acknowledges this FIN and then leaves a time-wait socket behind,
                // unless the application had closed and the socket was one already.
                self.last_full_ack = !self.app_closed || self.fin_with_fin_ack;
                self.enter_time_wait(ctx);
            }
            _ => {}
        }
    }

    fn rtt_sample(&mut self, ctx: &Ctx<'_>, r: Duration) {
        let rto = &ctx.persona.tcp.connection.rto;
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                let diff = s.abs_diff(r);
                self.rttvar = self.rttvar.saturating_mul(3).saturating_add(diff) / 4;
                self.srtt = Some(s.saturating_mul(7).saturating_add(r) / 8);
            }
        }
        let base = self.srtt.unwrap_or(r);
        let floor = Ctx::ms(rto.variance_min_ms.max(1));
        let var = self.rttvar.saturating_mul(4).max(floor);
        self.rto = base
            .saturating_add(var)
            .clamp(Ctx::ms(rto.min_ms), Ctx::ms(rto.max_ms));
    }

    // -----------------------------------------------------------------------------------------
    // Output
    // -----------------------------------------------------------------------------------------

    fn unsent_offset(&self) -> usize {
        usize::try_from(self.snd_nxt.wrapping_sub(self.snd_una)).unwrap_or(usize::MAX)
    }

    fn fin_sent(&self) -> bool {
        self.fin_queued && self.unsent_offset() > self.send_buf.len()
    }

    /// Whether a full segment ending at `end` inside a longer write carries PSH.
    fn push_due(&self, ctx: &Ctx<'_>, end: u32, n: usize, eff_mss: usize) -> bool {
        let every = u32::from(ctx.persona.tcp.connection.push_every_segments);
        if every == 0 || n < eff_mss {
            return false;
        }
        let full = u32::try_from(eff_mss).unwrap_or(u32::MAX).max(1);
        let every = every.min((self.max_snd_wnd / 2 / full).max(1));
        end.wrapping_sub(self.pushed_seq) >= every.saturating_mul(full)
    }

    /// Whether the segment `seq..end` of `n` bytes carries PSH; `last` when it ends the
    /// queued data.
    fn push_flag(
        &mut self,
        ctx: &Ctx<'_>,
        seq: u32,
        end: u32,
        n: usize,
        eff_mss: usize,
        last: bool,
    ) -> bool {
        let keeps = ctx.persona.tcp.connection.push_every_segments > 0;
        if keeps && seq_lt(seq, self.snd_max) {
            return last || self.was_pushed(seq, end);
        }
        let push = last || self.push_due(ctx, end, n, eff_mss);
        if push {
            self.mark_pushed(keeps, end);
        }
        push
    }

    /// Remembers that the segment ending at `end` carries PSH, for its retransmissions.
    fn mark_pushed(&mut self, keeps: bool, end: u32) {
        if !seq_gt(end, self.pushed_seq) {
            return;
        }
        self.pushed_seq = end;
        if keeps {
            self.push_ends.push_back(end);
            if self.push_ends.len() > MAX_PUSH_ENDS {
                self.push_ends.pop_front();
            }
        }
    }

    /// Whether a segment sent with PSH ended inside `seq..end`.
    fn was_pushed(&self, seq: u32, end: u32) -> bool {
        self.push_ends
            .iter()
            .any(|e| seq_gt(*e, seq) && seq_le(*e, end))
    }

    /// The flags of a retransmission of `seq..end`; `last` when it ends the queued data.
    /// Without `push_every_segments` every retransmitted segment of the caller's kind that
    /// asks for it (`always`) carries PSH.
    fn resend_flags(&self, ctx: &Ctx<'_>, seq: u32, end: u32, last: bool, always: bool) -> u8 {
        let keeps = ctx.persona.tcp.connection.push_every_segments > 0;
        let push = if keeps {
            last || self.was_pushed(seq, end)
        } else {
            always || last
        };
        if push {
            TcpFlags::ACK | TcpFlags::PSH
        } else {
            TcpFlags::ACK
        }
    }

    /// Sends what windows allow: data, then FIN, then a pending ACK.
    pub(crate) fn output(&mut self, ctx: &mut Ctx<'_>) {
        if std::mem::take(&mut self.close_pending) {
            self.send_written(ctx);
            self.fin_queued = true;
        }
        let can_send = self.can_send_state();
        let mut sent_any = false;
        if can_send {
            let opt_now = u16::try_from(self.seg_options(ctx).len()).unwrap_or(40);
            let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len.max(opt_now));
            let nagle = ctx.persona.tcp.connection.nagle && !self.nodelay;
            self.restart_window_after_idle(ctx);
            let as_sent = ctx.persona.tcp.connection.retransmit_as_sent;
            if as_sent && seq_lt(self.snd_nxt, self.snd_max) {
                sent_any = self.retransmit_pending(ctx);
            }
            // New data; without `retransmit_as_sent` also what is cut again after a timeout.
            while !(as_sent && seq_lt(self.snd_nxt, self.snd_max)) {
                let off = self.unsent_offset();
                let avail = self.send_buf.len().saturating_sub(off);
                if avail == 0 {
                    break;
                }
                let flight = self.snd_nxt.wrapping_sub(self.snd_una);
                let usable = self.usable_window();
                if usable == 0 {
                    if self.snd_wnd == 0 && flight == 0 && self.persist_deadline.is_none() {
                        self.persist_deadline = Some(ctx.now.saturating_add(self.rto));
                    }
                    break;
                }
                let n = avail.min(usable).min(eff_mss);
                let last = off + n == self.send_buf.len();
                // Sender silly window avoidance (RFC 9293 §3.8.6.2.1): a short segment is
                // not cut out of queued data just because a window ends there while earlier
                // data is in flight.
                if n < eff_mss && !last && flight > 0 {
                    break;
                }
                // Nor, on some systems, with nothing in flight: it waits for the persist
                // timer, which sends what fits.
                if self.window_holds(ctx.persona) {
                    if self.persist_deadline.is_none() {
                        self.persist_deadline =
                            Some(ctx.now.saturating_add(self.probe_wait(ctx.persona)));
                    }
                    break;
                }
                // Nagle (RFC 896, RFC 1122 §4.2.3.4): a short segment waits for the
                // outstanding data to be acknowledged, except the one carrying the end of a
                // stream being closed.
                if nagle
                    && n < eff_mss
                    && self.nagle_waits(ctx.persona, flight)
                    && !(last && self.fin_queued)
                {
                    break;
                }
                let payload: Vec<u8> = self.send_buf.range(off..off + n).copied().collect();
                let mut flags = TcpFlags::ACK;
                let seq = self.snd_nxt;
                let end = seq.wrapping_add(u32::try_from(n).unwrap_or(0));
                if self.push_flag(ctx, seq, end, n, eff_mss, last) {
                    flags |= TcpFlags::PSH;
                }
                let fin = self.fin_rides(ctx, n, last);
                if fin {
                    flags |= TcpFlags::FIN;
                }
                self.push_seg(ctx, seq, flags, payload);
                if n < eff_mss {
                    self.snd_sml = Some(end);
                }
                self.advance_snd(ctx, n, fin);
                if self.rtt_probe.is_none() && self.retx_count == 0 {
                    self.rtt_probe = Some((seq, ctx.now));
                    self.flight_sent = Some(ctx.now);
                }
                self.arm_retx(ctx);
                sent_any = true;
            }
            // A reply soon after the data it answers: later acknowledgments can wait for one.
            let soon = Ctx::ms(ctx.persona.tcp.connection.delayed_ack_ms);
            if sent_any
                && ctx.persona.tcp.connection.interactive_ack
                && self
                    .last_data_at
                    .is_some_and(|t| ctx.now.saturating_sub(t) < soon)
            {
                self.interactive = true;
            }
            if self.fin_queued
                && !self.fin_sent()
                && self.unsent_offset() == self.send_buf.len()
                && !(as_sent && seq_lt(self.snd_nxt, self.snd_max))
            {
                let seq = self.snd_nxt;
                self.push_seg(ctx, seq, TcpFlags::FIN | TcpFlags::ACK, Vec::new());
                self.advance_snd(ctx, 0, true);
                self.arm_retx(ctx);
                sent_any = true;
            }
        }
        // The wait before a probe counts from the last thing sent, with all of it in flight.
        if sent_any {
            self.schedule_probe(ctx);
        }
        let ack_state = !matches!(
            self.state,
            TcpState::SynSent | TcpState::SynReceived | TcpState::Closed
        );
        if self.ack_now && !sent_any && ack_state {
            let seq = self.snd_nxt;
            self.push_seg(ctx, seq, TcpFlags::ACK, Vec::new());
        }
        self.ack_now = false;
    }

    /// Data is queued, nothing is in flight, and the window is too small for the next
    /// segment, which the persona then holds back.
    fn window_holds(&self, p: &NetPersona) -> bool {
        // Only data not sent before waits: a retransmission is cut to the window and goes.
        if !p.tcp.connection.hold_window_limited
            || self.snd_nxt != self.snd_una
            || self.snd_max != self.snd_una
        {
            return false;
        }
        let avail = self.send_buf.len().saturating_sub(self.unsent_offset());
        let window = usize::try_from(self.snd_wnd).unwrap_or(usize::MAX);
        window > 0 && window < avail.min(self.segment_room(p, self.seg_opt_len))
    }

    /// The wait before the next probe of a window that lets nothing through.
    fn probe_wait(&self, p: &NetPersona) -> Duration {
        self.rto
            .saturating_mul(1u32 << self.persist_shift)
            .min(Ctx::ms(p.tcp.connection.rto.max_ms))
    }

    /// Sends what fits in a window that held the next segment back for a whole probe wait.
    fn send_window_limited(&mut self, ctx: &mut Ctx<'_>) {
        let off = self.unsent_offset();
        let room = usize::try_from(self.snd_wnd).unwrap_or(usize::MAX);
        let n = self.send_buf.len().saturating_sub(off).min(room);
        if n == 0 {
            return;
        }
        let payload: Vec<u8> = self.send_buf.range(off..off + n).copied().collect();
        let seq = self.snd_nxt;
        let fin = self.fin_rides(ctx, n, off + n == self.send_buf.len());
        let mut flags = TcpFlags::PSH | TcpFlags::ACK;
        if fin {
            flags |= TcpFlags::FIN;
        }
        self.push_seg(ctx, seq, flags, payload);
        self.advance_snd(ctx, n, fin);
        self.persist_shift = 0;
        let keeps = ctx.persona.tcp.connection.push_every_segments > 0;
        self.mark_pushed(keeps, seq.wrapping_add(u32::try_from(n).unwrap_or(0)));
        // This segment is on the retransmission timer, with no loss probe before it.
        self.probe_armed = false;
        self.retx_deadline = Some(ctx.now.saturating_add(self.rto));
    }

    /// New data after the connection sent nothing for longer than a timeout: the window is
    /// halved for each timeout that passed, no further than to the initial one.
    fn restart_window_after_idle(&mut self, ctx: &Ctx<'_>) {
        let c = &ctx.persona.tcp.connection;
        if !c.slow_start_after_idle
            || self.snd_nxt != self.snd_una
            || self.snd_max != self.snd_una
            || self.send_buf.is_empty()
        {
            return;
        }
        let Some(mut idle) = self.data_sent_at.map(|t| ctx.now.saturating_sub(t)) else {
            return;
        };
        if idle <= self.rto || self.rto.is_zero() {
            return;
        }
        let mss = u32::from(self.snd_mss).max(1);
        let initial = u32::from(c.initial_cwnd_segments);
        let mut segments = self.cwnd / mss;
        let threshold = (segments / 2).saturating_add(segments / 4);
        self.ssthresh = self.ssthresh.max(threshold.saturating_mul(mss));
        let least = initial.min(segments);
        // At most 32 halvings can change the count.
        for _ in 0..32 {
            idle = idle.saturating_sub(self.rto);
            if idle.is_zero() || segments <= least {
                break;
            }
            segments >>= 1;
        }
        self.cwnd = segments.max(least).saturating_mul(mss);
        self.ca_credit = 0;
        self.data_sent_at = Some(ctx.now);
    }

    /// Adds the peer's SACK blocks to the scoreboard (bounded; the ranges furthest from
    /// `snd_una` are forgotten first). True when they cover data not reported before.
    fn note_sack(&mut self, blocks: &[(u32, u32)], max: usize) -> bool {
        let una = self.snd_una;
        let before = self.sacked_bytes();
        for &(l, r) in blocks {
            if !seq_lt(l, r) || !seq_gt(r, una) || seq_gt(r, self.snd_max) {
                continue;
            }
            let mut l = if seq_lt(l, una) { una } else { l };
            let mut r = r;
            self.sacked.retain(|&(a, b)| {
                let touches = seq_le(a, r) && seq_ge(b, l);
                if touches {
                    if seq_lt(a, l) {
                        l = a;
                    }
                    if seq_gt(b, r) {
                        r = b;
                    }
                }
                !touches
            });
            self.sacked.push((l, r));
        }
        self.sacked.sort_by_key(|x| x.0.wrapping_sub(una));
        let grew = self.sacked_bytes() > before;
        self.sacked.truncate(max.max(1));
        grew
    }

    /// Retransmits the next hole below the highest SACKed sequence that was not yet
    /// retransmitted in this recovery (RFC 6675's next segment, one per call).
    fn retransmit_hole(&mut self, ctx: &mut Ctx<'_>) {
        let una = self.snd_una;
        let Some(highest) = self
            .sacked
            .iter()
            .map(|r| r.1)
            .max_by_key(|e| e.wrapping_sub(una))
        else {
            return;
        };
        let mut h = if seq_gt(self.high_rxt, una) {
            self.high_rxt
        } else {
            una
        };
        for _ in 0..=self.sacked.len() {
            match self
                .sacked
                .iter()
                .find(|(a, b)| seq_le(*a, h) && seq_lt(h, *b))
            {
                Some(&(_, b)) => h = b,
                None => break,
            }
        }
        if !seq_lt(h, highest) || !seq_lt(h, self.snd_max) {
            return;
        }
        let next_sacked = self
            .sacked
            .iter()
            .map(|r| r.0)
            .filter(|a| seq_gt(*a, h))
            .min_by_key(|a| a.wrapping_sub(una))
            .unwrap_or(highest);
        let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len);
        let off = usize::try_from(h.wrapping_sub(una)).unwrap_or(usize::MAX);
        let room = usize::try_from(next_sacked.wrapping_sub(h)).unwrap_or(0);
        if ctx.persona.tcp.connection.retransmit_as_sent {
            if let Some(end) = self.resend_from(ctx, h, eff_mss.min(room), false) {
                self.high_rxt = end;
            }
            return;
        }
        let n = eff_mss
            .min(room)
            .min(self.send_buf.len().saturating_sub(off));
        if n == 0 {
            return;
        }
        let payload: Vec<u8> = self.send_buf.range(off..off + n).copied().collect();
        let end = h.wrapping_add(u32::try_from(n).unwrap_or(0));
        let flags = self.resend_flags(ctx, h, end, off + n == self.send_buf.len(), false);
        self.push_seg(ctx, h, flags, payload);
        self.high_rxt = h.wrapping_add(u32::try_from(n).unwrap_or(0));
        self.rtt_probe = None;
    }

    fn retransmit_first(&mut self, ctx: &mut Ctx<'_>) {
        if ctx.persona.tcp.connection.retransmit_as_sent {
            let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len);
            if let Some(end) = self.resend_from(ctx, self.snd_una, eff_mss, true) {
                self.high_rxt = end;
            }
            return;
        }
        // Only what was sent before: the peer's acknowledgment of more would be refused as
        // one of data never sent.
        let sent = self.snd_max.wrapping_sub(self.snd_una);
        let sent = usize::try_from(sent).unwrap_or(usize::MAX);
        let len = self.send_buf.len().min(sent);
        if len > 0 {
            let eff_mss = self.segment_room(ctx.persona, self.seg_opt_len);
            let n = len.min(eff_mss);
            let payload: Vec<u8> = self.send_buf.range(..n).copied().collect();
            let seq = self.snd_una;
            let end = seq.wrapping_add(u32::try_from(n).unwrap_or(0));
            let flags = self.resend_flags(ctx, seq, end, n == self.send_buf.len(), true);
            self.push_seg(ctx, seq, flags, payload);
            self.high_rxt = seq.wrapping_add(u32::try_from(n).unwrap_or(0));
        } else if self.fin_sent() && !self.fin_acked {
            let seq = self.snd_una;
            self.push_seg(ctx, seq, TcpFlags::FIN | TcpFlags::ACK, Vec::new());
        }
        self.rtt_probe = None;
    }

    // -----------------------------------------------------------------------------------------
    // Timers
    // -----------------------------------------------------------------------------------------

    /// Fires every expired timer.
    pub(crate) fn on_timer(&mut self, ctx: &mut Ctx<'_>) {
        let now = ctx.now;
        let expired = |d: Option<Duration>| d.is_some_and(|d| d <= now);
        if expired(self.state_deadline) {
            self.state_deadline = None;
            match self.state {
                TcpState::TimeWait => self.close(CloseReason::Normal),
                TcpState::FinWait2 => self.close(CloseReason::Normal),
                _ => {}
            }
            if self.state == TcpState::Closed {
                return;
            }
        }
        if expired(self.retx_deadline) {
            self.retx_deadline = None;
            if std::mem::take(&mut self.probe_armed) && self.snd_una != self.snd_max {
                self.probe_end = Some(self.snd_max);
                self.send_probe(ctx);
                self.retx_deadline = Some(now.saturating_add(self.rto));
            } else {
                self.on_retransmit_timeout(ctx);
            }
            if self.state == TcpState::Closed {
                return;
            }
        }
        if expired(self.delack_deadline) {
            self.delack_deadline = None;
            self.ack_now = true;
            self.interactive = false;
        }
        if expired(self.persist_deadline) {
            self.persist_deadline = None;
            if self.window_holds(ctx.persona) && self.can_send_state() {
                self.send_window_limited(ctx);
            } else if self.snd_wnd == 0 && self.send_buf.len() > self.unsent_offset() {
                if self.persist_unanswered >= ctx.persona.tcp.connection.max_retransmits {
                    self.give_up(ctx, CloseReason::Timeout);
                    return;
                }
                self.persist_unanswered = self.persist_unanswered.saturating_add(1);
                let seq = self.snd_una.wrapping_sub(1);
                self.push_seg(ctx, seq, TcpFlags::ACK, Vec::new());
                self.persist_shift = self.persist_shift.saturating_add(1).min(16);
                let backoff = self
                    .rto
                    .saturating_mul(1u32 << self.persist_shift)
                    .min(Ctx::ms(ctx.persona.tcp.connection.rto.max_ms));
                self.persist_deadline = Some(now.saturating_add(backoff));
            }
        }
        if expired(self.keepalive_deadline) {
            self.keepalive_deadline = None;
            if let Some(k) = ctx.persona.tcp.connection.keepalive {
                if self.ka_probes >= k.probes {
                    self.give_up(ctx, CloseReason::KeepaliveTimeout);
                    return;
                }
                self.ka_probes = self.ka_probes.saturating_add(1);
                let payload = if k.probe_byte { vec![0u8] } else { Vec::new() };
                let seq = self.snd_una.wrapping_sub(1);
                self.push_seg(ctx, seq, TcpFlags::ACK, payload);
                self.keepalive_deadline = Some(now.saturating_add(Ctx::ms(k.interval_ms)));
            }
        }
        if self.state != TcpState::Closed {
            self.output(ctx);
        }
    }

    fn give_up(&mut self, ctx: &mut Ctx<'_>, reason: CloseReason) {
        let c = &ctx.persona.tcp.connection;
        if c.on_retransmit_exhausted == Exhausted::Reset
            || (c.keepalive_timeout_resets && reason == CloseReason::KeepaliveTimeout)
        {
            let rst = self.active_reset(ctx);
            ctx.out.push(rst);
        }
        self.close(reason);
    }

    fn on_retransmit_timeout(&mut self, ctx: &mut Ctx<'_>) {
        let p = ctx.persona;
        self.probe_armed = false;
        match self.state {
            TcpState::SynReceived | TcpState::SynSent => {
                let sched = if self.state == TcpState::SynReceived {
                    &p.tcp.syn_ack.retransmit
                } else {
                    &p.tcp.active_open.retransmit
                };
                self.hs_tries = self.hs_tries.saturating_add(1);
                match sched.timeouts_ms.get(self.hs_tries) {
                    Some(wait) => {
                        if self.state == TcpState::SynReceived {
                            self.resend_syn_ack(ctx);
                        } else {
                            self.flow_generation = self.flow_generation.wrapping_add(1);
                            let syn = self.syn(ctx);
                            ctx.out.push(syn);
                        }
                        self.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(*wait)));
                    }
                    None => {
                        if sched.on_exhausted == Exhausted::Reset
                            && self.state == TcpState::SynReceived
                        {
                            let mut rst = self.reset_segment(ctx);
                            rst.seq = self.iss.wrapping_add(1);
                            rst.class = ReplyClass::SynAck;
                            ctx.out.push(rst);
                        }
                        self.close(CloseReason::HandshakeTimeout);
                    }
                }
            }
            TcpState::Established
            | TcpState::CloseWait
            | TcpState::FinWait1
            | TcpState::Closing
            | TcpState::LastAck => {
                if self.snd_una == self.snd_max {
                    return;
                }
                if self.retx_count >= p.tcp.connection.max_retransmits {
                    self.give_up(ctx, CloseReason::Timeout);
                    return;
                }
                self.retx_count = self.retx_count.saturating_add(1);
                // Into a closed window the retransmissions are probes to Linux, which keep
                // the flow label (`zerowin6/closed`).
                if self.snd_wnd != 0 {
                    self.flow_generation = self.flow_generation.wrapping_add(1);
                }
                // RFC 2018 §8: after a timeout, SACK information is not relied upon.
                self.sacked.clear();
                self.undo = None;
                self.probe_end = None;
                self.in_recovery = false;
                self.dupacks = 0;
                self.recover = self.snd_max;
                let max = Ctx::ms(p.tcp.connection.rto.max_ms);
                self.rto = self.rto.saturating_mul(2).min(max);
                let flight = self.snd_max.wrapping_sub(self.snd_una);
                let mss = u32::from(self.snd_mss);
                self.ssthresh = (flight / 2).max(mss.saturating_mul(2));
                self.ca_credit = 0;
                self.cwnd = mss;
                self.rtt_probe = None;
                if self.snd_wnd == 0 && p.tcp.connection.retransmit_into_zero_window {
                    // The window closed on data in flight: its first segment goes again.
                    self.retransmit_first(ctx);
                    self.arm_retx(ctx);
                    return;
                }
                self.snd_nxt = self.snd_una;
                // One segment as first sent, and the following ones as acknowledgments come.
                let again = if p.tcp.connection.retransmit_as_sent && self.snd_wnd != 0 {
                    let eff_mss = self.segment_room(p, self.seg_opt_len);
                    self.resend_from(ctx, self.snd_una, eff_mss, false)
                } else {
                    None
                };
                match again {
                    Some(end) => self.snd_nxt = end,
                    None => self.output(ctx),
                }
                if self.snd_nxt != self.snd_una {
                    self.arm_retx(ctx);
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // Application
    // -----------------------------------------------------------------------------------------

    fn app_error(&self) -> Option<ConnError> {
        match self.close_reason {
            Some(CloseReason::ResetByPeer) => Some(ConnError::Reset),
            Some(CloseReason::Timeout | CloseReason::KeepaliveTimeout) => Some(ConnError::TimedOut),
            Some(CloseReason::HandshakeTimeout) => Some(ConnError::TimedOut),
            Some(CloseReason::Aborted | CloseReason::Evicted) => Some(ConnError::Closed),
            Some(CloseReason::Normal) | None => None,
        }
    }

    /// Copies application data into the send buffer.
    pub(crate) fn app_send(&mut self, data: &[u8], headroom: usize) -> Result<usize, ConnError> {
        if let Some(e) = self.app_error() {
            return Err(e);
        }
        if self.fin_queued || self.close_pending || self.app_closed {
            return Err(ConnError::Closed);
        }
        match self.state {
            TcpState::SynSent | TcpState::SynReceived => return Err(ConnError::NotConnected),
            TcpState::Established | TcpState::CloseWait => {}
            _ => return Err(ConnError::Closed),
        }
        let space = self
            .send_cap
            .saturating_sub(self.send_buf.len())
            .min(headroom);
        if space == 0 {
            return Err(ConnError::WouldBlock);
        }
        let n = data.len().min(space);
        self.send_buf.extend(data.get(..n).unwrap_or(&[]));
        Ok(n)
    }

    /// Bytes the application may still write without blocking.
    pub(crate) fn send_space(&self) -> usize {
        self.send_cap.saturating_sub(self.send_buf.len())
    }

    /// Bytes ready to read.
    pub(crate) fn readable(&self) -> usize {
        self.rcv_buf.len()
    }

    /// True when the peer's FIN has been received (end of stream once drained).
    pub(crate) fn eof(&self) -> bool {
        self.fin_rcvd
    }

    /// How many bytes are left before the urgent mark; zero when the next read starts there.
    pub(crate) fn urgent_mark(&self) -> Option<usize> {
        self.urg_mark
    }

    /// Copies received data to `buf`. `Ok(0)` means end of stream.
    pub(crate) fn app_recv(&mut self, buf: &mut [u8]) -> Result<usize, ConnError> {
        if self.rcv_buf.is_empty() {
            if let Some(e) = self.app_error() {
                return Err(e);
            }
            if self.fin_rcvd || self.state == TcpState::Closed {
                return Ok(0);
            }
            if matches!(self.state, TcpState::SynSent | TcpState::SynReceived) {
                return Err(ConnError::NotConnected);
            }
            return Err(ConnError::WouldBlock);
        }
        let n = buf.len().min(self.rcv_buf.len());
        // A read stops at a mark ahead of it; a mark it starts at is behind it afterwards.
        let mark = self.urg_mark.filter(|mark| *mark > 0);
        let n = mark.map_or(n, |mark| n.min(mark));
        self.urg_mark = mark.map(|mark| mark.saturating_sub(n));
        for (dst, src) in buf.iter_mut().zip(self.rcv_buf.drain(..n)) {
            *dst = src;
        }
        if self.ack_when_read && self.rcv_buf.is_empty() {
            self.ack_when_read = false;
            self.ack_now = true;
        }
        // Window update when the window opened by at least two segments or half the buffer.
        let free = self.room();
        let adv = usize::try_from(self.rcv_adv.wrapping_sub(self.rcv_nxt)).unwrap_or(0);
        let gain = free.saturating_sub(adv);
        let threshold = (usize::from(self.snd_mss) * 2).min(self.rcv_cap / 2);
        if gain >= threshold.max(1) && self.state != TcpState::Closed {
            self.ack_now = true;
        }
        Ok(n)
    }

    /// Whether an output pass would emit something now: a pending ACK, unsent data the send
    /// and congestion windows allow, or a FIN that may go. Unsent data behind a closed window
    /// does not count: the persist or retransmission timer covers it.
    pub(crate) fn wants_output(&self) -> bool {
        if self.ack_now || self.close_pending {
            return true;
        }
        if !self.can_send_state() {
            return false;
        }
        let off = self.unsent_offset();
        let avail = self.send_buf.len().saturating_sub(off);
        if avail > 0 {
            let usable = self.usable_window();
            if usable == 0 {
                return self.snd_wnd == 0
                    && self.snd_nxt == self.snd_una
                    && self.persist_deadline.is_none();
            }
            let p = &self.persona.tcp.connection;
            let eff_mss = self.segment_room(&self.persona, self.seg_opt_len);
            let flight = self.snd_nxt.wrapping_sub(self.snd_una);
            let n = avail.min(usable).min(eff_mss);
            let nagle = p.nagle
                && !self.nodelay
                && !self.fin_queued
                && self.nagle_waits(&self.persona, flight);
            let held = n < eff_mss && flight > 0 && (n < avail || nagle);
            let probing = self.window_holds(&self.persona) && self.persist_deadline.is_some();
            return !held && !probing;
        }
        self.fin_queued && !self.fin_sent()
    }

    /// Whether what is in flight keeps a short segment back under Nagle's algorithm. Data
    /// sent before is never held again.
    fn nagle_waits(&self, p: &NetPersona, flight: u32) -> bool {
        if seq_lt(self.snd_nxt, self.snd_max) {
            false
        } else if p.tcp.connection.nagle_minshall {
            self.snd_sml.is_some_and(|s| seq_gt(s, self.snd_una))
        } else {
            flight > 0
        }
    }

    /// Disables (or re-enables) Nagle's algorithm for this connection.
    pub(crate) fn set_nodelay(&mut self, on: bool) {
        self.nodelay = on;
    }

    /// Queues urgent data: like [`Conn::app_send`], and the urgent pointer then designates the
    /// last byte accepted.
    pub(crate) fn app_send_urgent(
        &mut self,
        data: &[u8],
        headroom: usize,
    ) -> Result<usize, ConnError> {
        let n = self.app_send(data, headroom)?;
        if n > 0 {
            let end = self
                .snd_una
                .wrapping_add(u32::try_from(self.send_buf.len()).unwrap_or(u32::MAX));
            self.snd_up = Some(end);
        }
        Ok(n)
    }

    /// Takes the urgent byte held out of band, if any.
    pub(crate) fn app_recv_urgent(&mut self) -> Option<u8> {
        self.oob.take()
    }

    fn can_send_state(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck
        )
    }

    /// Bytes the send and congestion windows allow beyond what is in flight.
    fn usable_window(&self) -> usize {
        let flight = self.snd_nxt.wrapping_sub(self.snd_una);
        let wnd = self.snd_wnd.min(self.cwnd.max(u32::from(self.snd_mss)));
        usize::try_from(wnd.saturating_sub(flight)).unwrap_or(0)
    }

    /// Sends what may leave of the data written so far, ahead of a FIN: under
    /// `fin_on_last_data` what a write would have sent at once goes without it.
    fn send_written(&mut self, ctx: &mut Ctx<'_>) {
        if !ctx.persona.tcp.connection.fin_on_last_data || self.fin_queued {
            return;
        }
        // A pending acknowledgment waits for the FIN when no data takes it.
        let ack = std::mem::take(&mut self.ack_now);
        let before = ctx.out.len();
        self.output(ctx);
        if ctx.out.len() == before {
            self.ack_now = ack;
        }
    }

    /// Half-close: send FIN after pending data.
    pub(crate) fn app_shutdown(&mut self) {
        if matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::SynReceived | TcpState::SynSent
        ) {
            self.close_pending = true;
        }
    }

    /// Full close by the application. The connection lingers until the protocol is done.
    pub(crate) fn app_close(&mut self, ctx: &mut Ctx<'_>) {
        self.app_closed = true;
        self.app_attached = false;
        let unread = !self.rcv_buf.is_empty();
        let c = &ctx.persona.tcp.connection;
        match self.state {
            TcpState::Closed | TcpState::TimeWait => {}
            TcpState::SynSent => self.close(CloseReason::Aborted),
            _ if unread && c.close_with_unread_data == CloseAction::Reset => {
                self.app_abort(ctx);
            }
            TcpState::FinWait2 => {
                self.state_deadline = Some(ctx.now.saturating_add(Ctx::ms(c.fin_wait2_timeout_ms)));
            }
            _ => self.close_pending = true,
        }
    }

    /// Abort: send a reset and close.
    pub(crate) fn app_abort(&mut self, ctx: &mut Ctx<'_>) {
        if !matches!(
            self.state,
            TcpState::Closed | TcpState::TimeWait | TcpState::SynSent
        ) {
            let rst = self.active_reset(ctx);
            ctx.out.push(rst);
        }
        self.close(CloseReason::Aborted);
    }

    /// Snapshot for the application.
    pub(crate) fn status(&self) -> ConnStatus {
        ConnStatus {
            state: self.state,
            local: self.local,
            remote: self.remote,
            readable: self.rcv_buf.len(),
            send_space: self.send_space(),
            unacked: self.send_buf.len(),
            eof: self.fin_rcvd && self.rcv_buf.is_empty(),
            error: self.app_error(),
            close_reason: self.close_reason,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            urgent_pending: self.oob.is_some(),
        }
    }
}

/// Application-visible state of a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnStatus {
    /// TCP state.
    pub state: TcpState,
    /// Local end.
    pub local: SocketAddr,
    /// Remote end.
    pub remote: SocketAddr,
    /// Bytes ready to read.
    pub readable: usize,
    /// Bytes that can be written without blocking.
    pub send_space: usize,
    /// Bytes written but not yet acknowledged.
    pub unacked: usize,
    /// End of stream reached (FIN received and everything read).
    pub eof: bool,
    /// Error the next operation would report.
    pub error: Option<ConnError>,
    /// Why the connection closed, once it has.
    pub close_reason: Option<CloseReason>,
    /// Payload bytes received.
    pub bytes_in: u64,
    /// Payload bytes sent.
    pub bytes_out: u64,
    /// An urgent byte is held out of band (read it with `Stack::recv_urgent`).
    #[serde(default)]
    pub urgent_pending: bool,
}

/// Window of a SYN-ACK per the persona rule.
pub(crate) fn eval_window(rule: &WindowRule, view: &SynView, own_mss: u16, peer_mss: u16) -> u16 {
    match rule {
        WindowRule::Fixed { value } => *value,
        WindowRule::WholeSegments { limit } => {
            let option = if view.timestamp { 12 } else { 0 };
            let segment = own_mss.saturating_sub(option).max(1);
            (limit / segment).saturating_mul(segment)
        }
        WindowRule::MssMultiple {
            multiplier,
            source,
            fallback,
        } => {
            let mss = match source {
                MssSource::Peer => match view.mss {
                    Some(m) => m,
                    None => return *fallback,
                },
                MssSource::Effective => own_mss.min(peer_mss),
            };
            let w = u32::from(mss).saturating_mul(u32::from(*multiplier));
            u16::try_from(w.min(65_535)).unwrap_or(u16::MAX)
        }
        WindowRule::Table { cases, default } => cases
            .iter()
            .find(|c| c.when.eval(view))
            .map_or(*default, |c| c.value),
    }
}

/// Urgent pointer per rule.
pub(crate) fn urgent_value(rule: UrgentRule, probe: u16) -> u16 {
    match rule {
        UrgentRule::Zero => 0,
        UrgentRule::Echo => probe,
        UrgentRule::Fixed(v) => v,
    }
}
