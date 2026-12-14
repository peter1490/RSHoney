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
use crate::events::{ClientSyn, CloseReason, ConnId};
use crate::persona::{
    CloseAction, Exhausted, MssSource, NetPersona, OptionValues, ProbeClass, ReplyClass, SynView,
    TsEcrRule, UrgentRule, WindowRule, layout_render_slots,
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
    /// Bytes this connection may still add to its buffers (global budget).
    pub headroom: usize,
    pub out: Vec<SegOut>,
}

impl Ctx<'_> {
    fn ms(ms: u32) -> Duration {
        Duration::from_millis(u64::from(ms))
    }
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
}

/// One connection.
pub(crate) struct Conn {
    pub id: ConnId,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: TcpState,
    pub passive: bool,
    pub client_syn: Option<Arc<ClientSyn>>,

    // Handshake.
    syn_view: SynView,
    syn_urgent: u16,
    syn_tsval: u32,
    hs_tries: usize,
    syn_ack_window: u16,
    our_syn: SynView,

    // Negotiated.
    snd_mss: u16,
    snd_wscale: u8,
    rcv_wscale: u8,
    ts_ok: bool,
    sack_ok: bool,
    ecn_ok: bool,
    ts_offset: u32,
    ts_recent: u32,
    seg_opt_len: u16,

    // Send side.
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    send_buf: VecDeque<u8>,
    send_cap: usize,
    fin_queued: bool,
    fin_acked: bool,

    // Receive side.
    irs: u32,
    rcv_nxt: u32,
    rcv_off: u64,
    rcv_adv: u32,
    rcv_buf: VecDeque<u8>,
    rcv_cap: usize,
    reasm: Reassembler,
    rcv_fin_seq: Option<u32>,
    fin_rcvd: bool,

    // Timers.
    rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    rtt_probe: Option<(u32, Duration)>,
    retx_deadline: Option<Duration>,
    retx_count: u8,
    delack_deadline: Option<Duration>,
    unacked_segs: u8,
    ack_now: bool,
    keepalive_deadline: Option<Duration>,
    ka_probes: u8,
    persist_deadline: Option<Duration>,
    persist_shift: u8,
    persist_unanswered: u8,
    state_deadline: Option<Duration>,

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
    #[allow(clippy::too_many_arguments)]
    fn blank(
        id: ConnId,
        local: SocketAddr,
        remote: SocketAddr,
        state: TcpState,
        passive: bool,
        iss: u32,
        ts_offset: u32,
        persona: &NetPersona,
    ) -> Conn {
        let c = &persona.tcp.connection;
        Conn {
            id,
            local,
            remote,
            state,
            passive,
            client_syn: None,
            syn_view: SynView::default(),
            syn_urgent: 0,
            syn_tsval: 0,
            hs_tries: 0,
            syn_ack_window: 0,
            our_syn: SynView::default(),
            snd_mss: persona.tcp.syn_validation.default_peer_mss,
            snd_wscale: 0,
            rcv_wscale: 0,
            ts_ok: false,
            sack_ok: false,
            ecn_ok: false,
            ts_offset,
            ts_recent: 0,
            seg_opt_len: 0,
            iss,
            snd_una: iss,
            snd_nxt: iss.wrapping_add(1),
            snd_max: iss.wrapping_add(1),
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            send_buf: VecDeque::new(),
            send_cap: usize::try_from(c.snd_buffer).unwrap_or(usize::MAX),
            fin_queued: false,
            fin_acked: false,
            irs: 0,
            rcv_nxt: 0,
            rcv_off: 0,
            rcv_adv: 0,
            rcv_buf: VecDeque::new(),
            rcv_cap: usize::try_from(c.rcv_buffer).unwrap_or(usize::MAX),
            reasm: Reassembler::default(),
            rcv_fin_seq: None,
            fin_rcvd: false,
            rto: Ctx::ms(c.rto.initial_ms),
            srtt: None,
            rttvar: Duration::ZERO,
            rtt_probe: None,
            retx_deadline: None,
            retx_count: 0,
            delack_deadline: None,
            unacked_segs: 0,
            ack_now: false,
            keepalive_deadline: None,
            ka_probes: 0,
            persist_deadline: None,
            persist_shift: 0,
            persist_unanswered: 0,
            state_deadline: None,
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
        }
    }

    /// A connection opened by a SYN to a listening port. Returns it with its SYN-ACK queued.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn passive(
        id: ConnId,
        local: SocketAddr,
        remote: SocketAddr,
        iss: u32,
        seg: &SegIn<'_>,
        view: SynView,
        ts_offset: u32,
        ctx: &mut Ctx<'_>,
    ) -> Conn {
        let p = ctx.persona;
        let mut c = Conn::blank(
            id,
            local,
            remote,
            TcpState::SynReceived,
            true,
            iss,
            ts_offset,
            p,
        );
        let v = &p.tcp.syn_validation;
        let peer_mss = view.mss.unwrap_or(v.default_peer_mss).max(v.min_peer_mss);
        c.syn_view = view;
        c.syn_urgent = seg.urgent;
        c.syn_tsval = seg.opts.timestamp.map(|t| t.0).unwrap_or(0);
        c.irs = seg.seq;
        c.rcv_nxt = seg.seq.wrapping_add(1);
        c.snd_wnd = u32::from(seg.window);
        c.snd_wl1 = seg.seq;
        c.snd_wl2 = 0;
        let sa = &p.tcp.syn_ack;
        let rendered = sa.options.render(&view, &c.option_values(ctx, 0));
        c.sack_ok = rendered.sack_permitted && view.sack_permitted;
        c.ts_ok = rendered.timestamp && view.timestamp;
        if rendered.window_scale
            && let Some(ws) = view.window_scale
        {
            c.snd_wscale = ws.min(v.max_window_scale);
            c.rcv_wscale = sa.window_scale;
        }
        if c.ts_ok {
            c.ts_recent = seg.opts.timestamp.map(|t| t.0).unwrap_or(0);
        }
        c.snd_mss = peer_mss.min(sa.mss.value).max(1);
        c.ecn_ok = view.ecn_setup && sa.ecn.setup_reply.any(TcpFlags::ECE);
        c.syn_ack_window = eval_window(&sa.window, &view, sa.mss.value, peer_mss);
        c.rcv_adv = c.rcv_nxt.wrapping_add(u32::from(c.syn_ack_window));
        c.init_cwnd(p);
        c.measure_seg_options(ctx);
        let first = sa.retransmit.timeouts_ms.first().copied().unwrap_or(1000);
        c.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(first)));
        let synack = c.syn_ack(ctx);
        ctx.out.push(synack);
        c
    }

    /// A connection opened by the application. Returns it with its SYN queued.
    pub(crate) fn active(
        id: ConnId,
        local: SocketAddr,
        remote: SocketAddr,
        iss: u32,
        ts_offset: u32,
        ctx: &mut Ctx<'_>,
    ) -> Conn {
        let p = ctx.persona;
        let mut c = Conn::blank(
            id,
            local,
            remote,
            TcpState::SynSent,
            false,
            iss,
            ts_offset,
            p,
        );
        let ao = &p.tcp.active_open;
        let rendered = layout_render_slots(ao.options.iter(), ao.padding, &c.option_values(ctx, 0));
        c.our_syn = SynView {
            mss: rendered.mss.then_some(p.tcp.syn_ack.mss.value),
            window_scale: rendered.window_scale.then_some(p.tcp.syn_ack.window_scale),
            sack_permitted: rendered.sack_permitted,
            timestamp: rendered.timestamp,
            ecn_setup: ao.ecn_setup,
        };
        c.app_attached = true;
        let first = ao.retransmit.timeouts_ms.first().copied().unwrap_or(1000);
        c.retx_deadline = Some(ctx.now.saturating_add(Ctx::ms(first)));
        let syn = c.syn(ctx);
        ctx.out.push(syn);
        c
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
            mss: ctx.persona.tcp.syn_ack.mss.value,
            window_scale: ctx.persona.tcp.syn_ack.window_scale,
            timestamp: (self.tsval(ctx), tsecr),
        }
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
        let vals = self.option_values(ctx, self.ts_recent);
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
                .map_or(sa.mss.value, |m| m.min(sa.mss.value))
        } else {
            sa.mss.value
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
            window: ao.window,
            x2: 0,
            urgent: 0,
            options: opts.bytes,
            payload: Vec::new(),
            class: ReplyClass::ActiveOpen,
            ect: false,
        }
    }

    /// Bytes held in buffers.
    pub(crate) fn buffered(&self) -> usize {
        self.send_buf
            .len()
            .saturating_add(self.rcv_buf.len())
            .saturating_add(self.reasm.bytes())
    }

    pub(crate) fn is_half_open(&self) -> bool {
        self.state == TcpState::SynReceived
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

    fn reset_segment(&self, ctx: &Ctx<'_>) -> SegOut {
        let c = &ctx.persona.tcp.connection;
        SegOut {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: c.reset_flags,
            window: c.reset_window,
            x2: 0,
            urgent: 0,
            options: Vec::new(),
            payload: Vec::new(),
            class: ReplyClass::Established,
            ect: false,
        }
    }

    /// Window field value for an outgoing segment; records the advertised right edge.
    fn window_field(&mut self) -> u16 {
        let free = self
            .rcv_cap
            .saturating_sub(self.rcv_buf.len())
            .saturating_sub(self.reasm.bytes());
        let max = (65_535u64) << self.rcv_wscale;
        let free = u32::try_from(u64::try_from(free).unwrap_or(u64::MAX).min(max)).unwrap_or(0);
        // The new window, rounded down to the scale unit; but the right edge already
        // advertised never moves left (RFC 9293 §3.8.6.2.2): when it would, the old edge is
        // kept and rounded up, as common stacks do.
        let down = (free >> self.rcv_wscale).min(65_535);
        let old = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let old = if (old as i32) < 0 { 0 } else { old };
        let field = if down << self.rcv_wscale >= old {
            down
        } else {
            old.div_ceil(1u32 << self.rcv_wscale).min(65_535)
        };
        let field = u16::try_from(field).unwrap_or(u16::MAX);
        let edge = self
            .rcv_nxt
            .wrapping_add(u32::from(field) << self.rcv_wscale);
        if seq_gt(edge, self.rcv_adv) {
            self.rcv_adv = edge;
        }
        field
    }

    /// Queues a segment of the synchronised connection.
    fn push_seg(&mut self, ctx: &mut Ctx<'_>, seq: u32, flags: u8, payload: Vec<u8>) {
        let window = self.window_field();
        let options = self.seg_options(ctx);
        let ect = self.ecn_ok && ctx.persona.tcp.syn_ack.ecn.mark_data_ect && !payload.is_empty();
        if flags & TcpFlags::ACK != 0 {
            self.delack_deadline = None;
            self.unacked_segs = 0;
            self.ack_now = false;
        }
        ctx.out.push(SegOut {
            seq,
            ack: self.rcv_nxt,
            flags: TcpFlags(flags),
            window,
            x2: 0,
            urgent: 0,
            options,
            payload,
            class: ReplyClass::Established,
            ect,
        });
    }

    fn arm_retx(&mut self, ctx: &Ctx<'_>) {
        if self.retx_deadline.is_none() {
            self.retx_deadline = Some(ctx.now.saturating_add(self.rto));
        }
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
        self.rcv_adv = self
            .rcv_nxt
            .wrapping_add(u32::from(p.tcp.active_open.window));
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
        self.snd_mss = o
            .mss
            .unwrap_or(v.default_peer_mss)
            .max(v.min_peer_mss)
            .min(p.tcp.syn_ack.mss.value)
            .max(1);
        self.ecn_ok = self.our_syn.ecn_setup && seg.has(TcpFlags::ECE);
        self.snd_wnd = u32::from(seg.window);
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = seg.ack;
        self.init_cwnd(p);
        self.measure_seg_options(ctx);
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
                mss: o.mss,
                window_scale: o.window_scale,
                sack_permitted: o.sack_permitted,
                timestamp: o.timestamp.is_some(),
                ecn_setup: false,
            };
            self.syn_ack_window = p.tcp.active_open.window;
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

    fn on_synchronised(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) -> Outcome {
        let p = ctx.persona;
        // A retransmitted SYN while half-open: retransmit the SYN-ACK.
        if self.state == TcpState::SynReceived
            && seg.has(TcpFlags::SYN)
            && !seg.has(TcpFlags::ACK)
            && seg.seq == self.irs
        {
            let sa = self.syn_ack(ctx);
            ctx.out.push(sa);
            return Outcome::Done;
        }
        // PAWS (RFC 7323 §5).
        if self.ts_ok
            && !seg.has(TcpFlags::RST)
            && let Some((tsval, _)) = seg.opts.timestamp
            && seq_lt(tsval, self.ts_recent)
        {
            self.ack_now = true;
            return Outcome::Done;
        }
        if !self.acceptable(seg) {
            if !seg.has(TcpFlags::RST) {
                if self.state == TcpState::SynReceived && seg.has(TcpFlags::ACK) {
                    return Outcome::StatelessReply(ProbeClass::Ack);
                }
                self.ack_now = true;
            }
            return Outcome::Done;
        }
        if seg.has(TcpFlags::RST) {
            if seg.seq == self.rcv_nxt || !p.tcp.connection.challenge_ack {
                if self.state == TcpState::SynReceived && self.passive {
                    self.close(CloseReason::ResetByPeer);
                    return Outcome::Done;
                }
                self.close(CloseReason::ResetByPeer);
            } else {
                self.ack_now = true;
            }
            return Outcome::Done;
        }
        if seg.has(TcpFlags::SYN) {
            if p.tcp.connection.challenge_ack {
                self.ack_now = true;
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
        self.restart_keepalive(ctx);
        if self.state == TcpState::SynReceived {
            if seq_gt(seg.ack, self.snd_una) && seq_le(seg.ack, self.snd_max) {
                self.snd_una = self.iss.wrapping_add(1);
                self.retx_deadline = None;
                self.retx_count = 0;
                self.hs_tries = 0;
                self.state = TcpState::Established;
                self.just_established = true;
                self.snd_wnd = u32::from(seg.window) << self.snd_wscale;
                self.snd_wl1 = seg.seq;
                self.snd_wl2 = seg.ack;
                self.restart_keepalive(ctx);
                self.mark();
            } else {
                return Outcome::StatelessReply(ProbeClass::Ack);
            }
        }
        // Timestamp bookkeeping (RFC 7323 §4.3).
        if self.ts_ok
            && let Some((tsval, _)) = seg.opts.timestamp
            && seq_le(seg.seq, self.rcv_nxt)
            && seq_ge(tsval, self.ts_recent)
        {
            self.ts_recent = tsval;
        }
        if seq_gt(seg.ack, self.snd_max) {
            self.ack_now = true;
            return Outcome::Done;
        }
        self.process_ack(ctx, seg);
        if self.state == TcpState::Closed {
            return Outcome::Done;
        }
        self.process_data(ctx, seg);
        Outcome::Done
    }

    fn process_ack(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) {
        let p = ctx.persona;
        self.persist_unanswered = 0;
        if seq_gt(seg.ack, self.snd_una) {
            let acked = seg.ack.wrapping_sub(self.snd_una);
            let acked_usize = usize::try_from(acked).unwrap_or(usize::MAX);
            let data_acked = acked_usize.min(self.send_buf.len());
            self.send_buf.drain(..data_acked);
            if acked_usize > data_acked && self.fin_queued {
                self.fin_acked = true;
            }
            self.snd_una = seg.ack;
            if seq_lt(self.snd_nxt, self.snd_una) {
                self.snd_nxt = self.snd_una;
            }
            self.dupacks = 0;
            if let Some((probe, sent)) = self.rtt_probe
                && seq_gt(seg.ack, probe)
            {
                self.rtt_sample(ctx, ctx.now.saturating_sub(sent));
                self.rtt_probe = None;
            }
            let mss = u32::from(self.snd_mss);
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(acked.min(mss));
            } else {
                let inc = (mss.saturating_mul(mss) / self.cwnd.max(1)).max(1);
                self.cwnd = self.cwnd.saturating_add(inc);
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
        } else if seg.ack == self.snd_una
            && seg.payload.is_empty()
            && !seg.has(TcpFlags::FIN)
            && self.snd_una != self.snd_max
            && u32::from(seg.window) << self.snd_wscale == self.snd_wnd
        {
            self.dupacks = self.dupacks.saturating_add(1);
            if self.dupacks == 3 {
                let flight = self.snd_max.wrapping_sub(self.snd_una);
                let mss = u32::from(self.snd_mss);
                self.ssthresh = (flight / 2).max(mss.saturating_mul(2));
                self.cwnd = self.ssthresh;
                self.retransmit_first(ctx);
            }
        }
        if seq_lt(self.snd_wl1, seg.seq)
            || (self.snd_wl1 == seg.seq && seq_le(self.snd_wl2, seg.ack))
        {
            self.snd_wnd = u32::from(seg.window) << self.snd_wscale;
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
            if self.snd_wnd > 0 {
                self.persist_deadline = None;
                self.persist_shift = 0;
            }
        }
        let c = &p.tcp.connection;
        if self.fin_acked {
            match self.state {
                TcpState::FinWait1 => {
                    self.state = TcpState::FinWait2;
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

    fn process_data(&mut self, ctx: &mut Ctx<'_>, seg: &SegIn<'_>) {
        let receiving = matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        );
        if !seg.payload.is_empty() {
            if receiving {
                self.accept_data(ctx, seg.seq, seg.payload);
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
                if self.state == TcpState::TimeWait {
                    self.enter_time_wait(ctx);
                }
            } else if seq_ge(fin_seq, self.rcv_nxt) {
                self.rcv_fin_seq = Some(fin_seq);
                self.ack_now = true;
            }
        }
        self.check_fin(ctx);
    }

    fn accept_data(&mut self, ctx: &mut Ctx<'_>, seq: u32, payload: &[u8]) {
        let c = &ctx.persona.tcp.connection;
        let delta = seq.wrapping_sub(self.rcv_nxt) as i32;
        let (start, data) = if delta < 0 {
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
        let free = self
            .rcv_cap
            .saturating_sub(self.rcv_buf.len())
            .saturating_sub(self.reasm.bytes());
        let adv = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        let adv = if (adv as i32) < 0 { 0 } else { adv };
        let slack = (1usize << self.rcv_wscale).saturating_sub(1);
        let limit = usize::try_from(adv)
            .unwrap_or(usize::MAX)
            .min(free.saturating_add(slack))
            .min(ctx.headroom);
        let start_usize = usize::try_from(start).unwrap_or(usize::MAX);
        if start_usize >= limit {
            self.ack_now = true;
            return;
        }
        let take = data.len().min(limit - start_usize);
        let data = data.get(..take).unwrap_or(&[]);
        if start == 0 {
            self.rcv_buf.extend(data);
            ctx.headroom = ctx.headroom.saturating_sub(data.len());
            self.advance_rcv(u32::try_from(data.len()).unwrap_or(0));
            while let Some(more) = self.reasm.take_from(self.rcv_off) {
                let n = more.len();
                self.rcv_buf.extend(more);
                self.advance_rcv(u32::try_from(n).unwrap_or(0));
            }
            self.mark();
            self.unacked_segs = self.unacked_segs.saturating_add(1);
            if self.unacked_segs >= c.ack_every_segments
                || !self.reasm.is_empty()
                || c.delayed_ack_ms == 0
            {
                self.ack_now = true;
            } else if self.delack_deadline.is_none() {
                self.delack_deadline = Some(ctx.now.saturating_add(Ctx::ms(c.delayed_ack_ms)));
            }
        } else {
            let off = self.rcv_off.saturating_add(u64::from(start));
            let before = self.reasm.bytes();
            if self
                .reasm
                .insert(off, data, ctx.max_reasm_segs, ctx.headroom)
            {
                let grown = self.reasm.bytes().saturating_sub(before);
                ctx.headroom = ctx.headroom.saturating_sub(grown);
            }
            self.ack_now = true;
        }
    }

    fn advance_rcv(&mut self, n: u32) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(n);
        self.rcv_off = self.rcv_off.saturating_add(u64::from(n));
        self.bytes_in = self.bytes_in.saturating_add(u64::from(n));
    }

    fn check_fin(&mut self, ctx: &Ctx<'_>) {
        let Some(fs) = self.rcv_fin_seq else { return };
        if fs != self.rcv_nxt || self.fin_rcvd {
            return;
        }
        self.rcv_fin_seq = None;
        self.fin_rcvd = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.rcv_adv = self.rcv_adv.wrapping_add(1);
        self.ack_now = true;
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
            TcpState::FinWait2 => self.enter_time_wait(ctx),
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
        let var = self.rttvar.saturating_mul(4).max(Duration::from_millis(1));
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

    /// Sends what windows allow: data, then FIN, then a pending ACK.
    pub(crate) fn output(&mut self, ctx: &mut Ctx<'_>) {
        let can_send = self.can_send_state();
        let mut sent_any = false;
        if can_send {
            let eff_mss = usize::from(self.snd_mss.saturating_sub(self.seg_opt_len).max(1));
            loop {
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
                let payload: Vec<u8> = self.send_buf.range(off..off + n).copied().collect();
                let last = off + n == self.send_buf.len();
                let mut flags = TcpFlags::ACK;
                if last {
                    flags |= TcpFlags::PSH;
                }
                let seq = self.snd_nxt;
                self.push_seg(ctx, seq, flags, payload);
                let n32 = u32::try_from(n).unwrap_or(0);
                self.snd_nxt = self.snd_nxt.wrapping_add(n32);
                if seq_gt(self.snd_nxt, self.snd_max) {
                    self.bytes_out = self
                        .bytes_out
                        .saturating_add(u64::from(self.snd_nxt.wrapping_sub(self.snd_max)));
                    self.snd_max = self.snd_nxt;
                }
                if self.rtt_probe.is_none() && self.retx_count == 0 {
                    self.rtt_probe = Some((seq, ctx.now));
                }
                self.arm_retx(ctx);
                sent_any = true;
            }
            if self.fin_queued && !self.fin_sent() && self.unsent_offset() == self.send_buf.len() {
                let seq = self.snd_nxt;
                self.push_seg(ctx, seq, TcpFlags::FIN | TcpFlags::ACK, Vec::new());
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                if seq_gt(self.snd_nxt, self.snd_max) {
                    self.snd_max = self.snd_nxt;
                }
                match self.state {
                    TcpState::Established => self.state = TcpState::FinWait1,
                    TcpState::CloseWait => self.state = TcpState::LastAck,
                    _ => {}
                }
                self.arm_retx(ctx);
                sent_any = true;
            }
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

    fn retransmit_first(&mut self, ctx: &mut Ctx<'_>) {
        let len = self.send_buf.len();
        if len > 0 {
            let eff_mss = usize::from(self.snd_mss.saturating_sub(self.seg_opt_len).max(1));
            let n = len.min(eff_mss);
            let payload: Vec<u8> = self.send_buf.range(..n).copied().collect();
            let seq = self.snd_una;
            self.push_seg(ctx, seq, TcpFlags::ACK | TcpFlags::PSH, payload);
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
            self.on_retransmit_timeout(ctx);
            if self.state == TcpState::Closed {
                return;
            }
        }
        if expired(self.delack_deadline) {
            self.delack_deadline = None;
            self.ack_now = true;
        }
        if expired(self.persist_deadline) {
            self.persist_deadline = None;
            if self.snd_wnd == 0 && self.send_buf.len() > self.unsent_offset() {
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
        if ctx.persona.tcp.connection.on_retransmit_exhausted == Exhausted::Reset {
            let rst = self.reset_segment(ctx);
            ctx.out.push(rst);
        }
        self.close(reason);
    }

    fn on_retransmit_timeout(&mut self, ctx: &mut Ctx<'_>) {
        let p = ctx.persona;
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
                        let seg = if self.state == TcpState::SynReceived {
                            self.syn_ack(ctx)
                        } else {
                            self.syn(ctx)
                        };
                        ctx.out.push(seg);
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
                let max = Ctx::ms(p.tcp.connection.rto.max_ms);
                self.rto = self.rto.saturating_mul(2).min(max);
                let flight = self.snd_max.wrapping_sub(self.snd_una);
                let mss = u32::from(self.snd_mss);
                self.ssthresh = (flight / 2).max(mss.saturating_mul(2));
                self.cwnd = mss;
                self.snd_nxt = self.snd_una;
                self.rtt_probe = None;
                self.output(ctx);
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
        if self.fin_queued || self.app_closed {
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
        for (dst, src) in buf.iter_mut().zip(self.rcv_buf.drain(..n)) {
            *dst = src;
        }
        // Window update when the window opened by at least two segments or half the buffer.
        let free = self
            .rcv_cap
            .saturating_sub(self.rcv_buf.len())
            .saturating_sub(self.reasm.bytes());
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
        if self.ack_now {
            return true;
        }
        if !self.can_send_state() {
            return false;
        }
        let unsent = self.send_buf.len() > self.unsent_offset();
        if unsent {
            return self.usable_window() > 0;
        }
        self.fin_queued && !self.fin_sent()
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

    /// Half-close: send FIN after pending data.
    pub(crate) fn app_shutdown(&mut self) {
        if matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::SynReceived | TcpState::SynSent
        ) {
            self.fin_queued = true;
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
            _ => {
                self.fin_queued = true;
                self.output(ctx);
            }
        }
    }

    /// Abort: send a reset and close.
    pub(crate) fn app_abort(&mut self, ctx: &mut Ctx<'_>) {
        if !matches!(
            self.state,
            TcpState::Closed | TcpState::TimeWait | TcpState::SynSent
        ) {
            let rst = self.reset_segment(ctx);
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
}

/// Window of a SYN-ACK per the persona rule.
pub(crate) fn eval_window(rule: &WindowRule, view: &SynView, own_mss: u16, peer_mss: u16) -> u16 {
    match rule {
        WindowRule::Fixed { value } => *value,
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
