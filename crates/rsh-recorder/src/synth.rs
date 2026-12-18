//! Synthesises IP packets from recorded byte streams and datagrams so that standard analysers
//! can follow them.
//!
//! A TCP transcript becomes a three-way handshake, data segments of at most MSS bytes with
//! correct sequence and acknowledgement numbers and checksums, delayed ACKs, and FIN or RST
//! according to how the stream ended. Bytes that crossed the stream but were not recorded
//! (a recording limit was hit) advance the sequence space without a segment, so analysers show
//! the hole ("previous segment not captured") instead of silently joining both sides of it.
//!
//! Generation is lazy: [`TcpSynth`] yields one packet at a time, so synthesising a capture
//! needs memory for a handful of packets beyond the transcript itself.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use crate::config::{CloseAction, SynthesisConfig};
use crate::packet::{self, Endpoints, IpFields, IpPair, TcpFields, tcp_flags};
use crate::transcript::{Direction, Initiator, TerminationKind, Transcript, TranscriptItem};

/// One synthesised packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthPacket {
    /// Monotonic time the packet is stamped with.
    pub mono: Duration,
    /// From the decoy's point of view.
    pub dir: Direction,
    /// A complete IPv4 or IPv6 packet.
    pub data: Vec<u8>,
    /// Annotation for the analyst (stored as a PCAPNG packet comment).
    pub comment: Option<String>,
}

/// Initial sequence numbers and IP identifiers of a synthesised TCP conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSeeds {
    pub isn_client: u32,
    pub isn_server: u32,
    pub ip_id_client: u16,
    pub ip_id_server: u16,
}

impl TcpSeeds {
    /// Derives seeds from 12 random bytes.
    pub fn from_bytes(b: [u8; 12]) -> Self {
        Self {
            isn_client: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            isn_server: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            ip_id_client: u16::from_be_bytes([b[8], b[9]]),
            ip_id_server: u16::from_be_bytes([b[10], b[11]]),
        }
    }
}

/// The two ends of a synthesised TCP conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    fn idx(self) -> usize {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }
}

/// Where a [`TcpSynth`] stopped: sequence numbers, IP identifiers and pending state of the
/// conversation, to continue it over items recorded later (captures spilled while the session
/// runs). Opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthCursor {
    next_seq: [u32; 2],
    ip_id: [u16; 2],
    fin_sent: [bool; 2],
    unacked: [u32; 2],
    started: bool,
    ended: bool,
    pending_comment: Option<String>,
    last_mono: Duration,
}

impl SynthCursor {
    /// Whether the conversation has ended (its end item was synthesised).
    pub fn ended(&self) -> bool {
        self.ended
    }
}

/// Lazy TCP packet generator for one transcript.
#[derive(Debug)]
pub struct TcpSynth<'a> {
    t: &'a Transcript,
    cfg: &'a SynthesisConfig,
    /// Endpoints client → server.
    ep: Endpoints,
    mss: usize,
    /// Which side the peer is.
    peer_side: Side,
    next_seq: [u32; 2],
    ip_id: [u16; 2],
    fin_sent: [bool; 2],
    /// Segments sent by a side not yet acknowledged by the other.
    unacked: [u32; 2],
    started: bool,
    item: usize,
    offset: usize,
    done: bool,
    queue: VecDeque<SynthPacket>,
    pending_comment: Option<String>,
    last_mono: Duration,
    /// The end item was synthesised: nothing follows.
    ended: bool,
}

const SYNTH_NOTE: &str = "rsh-recorder: TCP/IP headers synthesised from the recorded byte \
stream; payload bytes and timing are as recorded, headers are not the observed ones";

impl<'a> TcpSynth<'a> {
    /// Starts generating packets for `t`.
    pub fn new(t: &'a Transcript, cfg: &'a SynthesisConfig, seeds: TcpSeeds) -> Self {
        let (client, server, peer_side): (SocketAddr, SocketAddr, Side) = match t.spec.initiator {
            Initiator::Peer => (t.spec.conn.peer, t.spec.conn.local, Side::Client),
            Initiator::Decoy => (t.spec.conn.local, t.spec.conn.peer, Side::Server),
        };
        let ep = Endpoints::new(client, server);
        let mss = match ep.ips {
            IpPair::V4 { .. } => cfg.mss_ipv4,
            IpPair::V6 { .. } => cfg.mss_ipv6,
        };
        Self {
            t,
            cfg,
            ep,
            mss: usize::from(mss.max(1)),
            peer_side,
            next_seq: [seeds.isn_client, seeds.isn_server],
            ip_id: [seeds.ip_id_client, seeds.ip_id_server],
            fin_sent: [false, false],
            unacked: [0, 0],
            started: false,
            item: 0,
            offset: 0,
            done: false,
            queue: VecDeque::new(),
            pending_comment: None,
            last_mono: t.opened.mono,
            ended: false,
        }
    }

    /// Continues the conversation of `cursor` from item `start_item` of `t` (the same stream,
    /// with items recorded since the cursor was taken). The handshake is not repeated.
    pub fn resume(
        t: &'a Transcript,
        cfg: &'a SynthesisConfig,
        cursor: SynthCursor,
        start_item: usize,
    ) -> Self {
        let mut s = Self::new(
            t,
            cfg,
            TcpSeeds {
                isn_client: 0,
                isn_server: 0,
                ip_id_client: 0,
                ip_id_server: 0,
            },
        );
        s.next_seq = cursor.next_seq;
        s.ip_id = cursor.ip_id;
        s.fin_sent = cursor.fin_sent;
        s.unacked = cursor.unacked;
        s.started = cursor.started;
        s.pending_comment = cursor.pending_comment;
        s.last_mono = cursor.last_mono.max(t.opened.mono);
        s.item = start_item.min(t.items.len());
        s.done = cursor.ended;
        s
    }

    /// The cursor after the packets generated so far. Take it once the iterator is exhausted:
    /// items after the last one available are then synthesised as if recorded afterwards (an
    /// acknowledgement the next item might have carried is sent on its own).
    pub fn cursor(&self) -> SynthCursor {
        SynthCursor {
            next_seq: self.next_seq,
            ip_id: self.ip_id,
            fin_sent: self.fin_sent,
            unacked: self.unacked,
            started: self.started,
            ended: self.ended,
            pending_comment: self.pending_comment.clone(),
            last_mono: self.last_mono,
        }
    }

    /// Index of the next item to synthesise.
    pub fn next_item(&self) -> usize {
        self.item
    }

    fn side_of(&self, dir: Direction) -> Side {
        // Inbound bytes are sent by the peer.
        match dir {
            Direction::Inbound => self.peer_side,
            Direction::Outbound => self.peer_side.other(),
        }
    }

    fn dir_of(&self, side: Side) -> Direction {
        if side == self.peer_side {
            Direction::Inbound
        } else {
            Direction::Outbound
        }
    }

    fn emit(
        &mut self,
        side: Side,
        mono: Duration,
        flags: u8,
        payload: &[u8],
        mss_option: Option<u16>,
        comment: Option<String>,
    ) {
        let s = side.idx();
        let o = side.other().idx();
        let ep = match side {
            Side::Client => self.ep,
            Side::Server => self.ep.reversed(),
        };
        let ack = if flags & tcp_flags::ACK != 0 {
            self.next_seq[o]
        } else {
            0
        };
        let id = self.ip_id[s];
        self.ip_id[s] = id.wrapping_add(1);
        let data = packet::tcp_packet(
            ep,
            IpFields {
                id,
                ttl: self.cfg.ttl,
            },
            TcpFields {
                seq: self.next_seq[s],
                ack,
                flags,
                window: self.cfg.window,
                mss_option,
            },
            payload,
        );
        let mono = mono.max(self.last_mono);
        self.last_mono = mono;
        let comment = match (self.pending_comment.take(), comment) {
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
            (a, b) => a.or(b),
        };
        self.queue.push_back(SynthPacket {
            mono,
            dir: self.dir_of(side),
            data,
            comment,
        });
        if flags & tcp_flags::ACK != 0 {
            self.unacked[o] = 0;
        }
    }

    fn add_comment(&mut self, c: String) {
        self.pending_comment = Some(match self.pending_comment.take() {
            Some(prev) => format!("{prev}; {c}"),
            None => c,
        });
    }

    fn pure_ack(&mut self, side: Side, mono: Duration) {
        self.emit(side, mono, tcp_flags::ACK, &[], None, None);
    }

    fn handshake(&mut self) {
        let at = self.t.opened.mono;
        let mss = u16::try_from(self.mss).unwrap_or(u16::MAX);
        self.emit(
            Side::Client,
            at,
            tcp_flags::SYN,
            &[],
            Some(mss),
            Some(SYNTH_NOTE.to_owned()),
        );
        self.next_seq[0] = self.next_seq[0].wrapping_add(1);
        // SYN-ACK acknowledges the client's SYN.
        self.emit(
            Side::Server,
            at,
            tcp_flags::SYN | tcp_flags::ACK,
            &[],
            Some(mss),
            None,
        );
        self.next_seq[1] = self.next_seq[1].wrapping_add(1);
        self.pure_ack(Side::Client, at);
    }

    /// Whether the item after the current one is data in the opposite direction.
    fn next_is_reply(&self, dir: Direction) -> bool {
        matches!(
            self.t.items.get(self.item.saturating_add(1)),
            Some(TranscriptItem::Data { dir: d, data, .. }) if *d != dir && !data.is_empty()
        )
    }

    fn fin(&mut self, side: Side, mono: Duration, comment: Option<String>) {
        let s = side.idx();
        if self.fin_sent[s] {
            return;
        }
        self.emit(
            side,
            mono,
            tcp_flags::FIN | tcp_flags::ACK,
            &[],
            None,
            comment,
        );
        self.next_seq[s] = self.next_seq[s].wrapping_add(1);
        self.fin_sent[s] = true;
        self.pure_ack(side.other(), mono);
    }

    fn rst(&mut self, side: Side, mono: Duration, comment: Option<String>) {
        self.emit(
            side,
            mono,
            tcp_flags::RST | tcp_flags::ACK,
            &[],
            None,
            comment,
        );
    }

    fn end(&mut self, mono: Duration, kind: TerminationKind, detail: Option<&str>) {
        let label = match detail {
            Some(d) => format!("rsh-recorder: stream end {kind:?} ({d})"),
            None => format!("rsh-recorder: stream end {kind:?}"),
        };
        let decoy = self.peer_side.other();
        let action = match kind {
            TerminationKind::PeerReset => {
                self.rst(self.peer_side, mono, Some(label));
                return;
            }
            TerminationKind::LocalAbort => CloseAction::Rst,
            TerminationKind::Timeout => self.cfg.on_timeout,
            TerminationKind::IoError => self.cfg.on_error,
            TerminationKind::Dropped => self.cfg.on_drop,
            TerminationKind::OpenAtFinish => CloseAction::None,
        };
        match action {
            CloseAction::None => self.add_comment(label),
            CloseAction::Rst => self.rst(decoy, mono, Some(label)),
            CloseAction::Fin => {
                if self.fin_sent[decoy.idx()] {
                    self.add_comment(label);
                } else {
                    self.fin(decoy, mono, Some(label));
                }
            }
        }
    }

    /// Generates the next few packets into the queue. Returns false when nothing is left.
    fn step(&mut self) -> bool {
        if !self.started {
            self.started = true;
            self.handshake();
            return true;
        }
        loop {
            let Some(item) = self.t.items.get(self.item) else {
                return false;
            };
            match item {
                TranscriptItem::Data { dir, at, data } => {
                    let side = self.side_of(*dir);
                    let rest = data.get(self.offset..).unwrap_or(&[]);
                    if rest.is_empty() {
                        // End of chunk (or empty chunk): acknowledge unless the reply will.
                        if self.unacked[side.idx()] > 0 && !self.next_is_reply(*dir) {
                            self.pure_ack(side.other(), at.mono);
                        }
                        self.item += 1;
                        self.offset = 0;
                        if !self.queue.is_empty() {
                            return true;
                        }
                        continue;
                    }
                    let n = rest.len().min(self.mss);
                    let seg = rest.get(..n).unwrap_or(&[]);
                    let last = n == rest.len();
                    let mut flags = tcp_flags::ACK;
                    if last {
                        flags |= tcp_flags::PSH;
                    }
                    self.emit(side, at.mono, flags, seg, None, None);
                    let s = side.idx();
                    self.next_seq[s] = self.next_seq[s].wrapping_add(n as u32);
                    self.unacked[s] = self.unacked[s].saturating_add(1);
                    self.offset += n;
                    if !last && self.unacked[s] >= self.cfg.ack_every_segments.max(1) {
                        self.pure_ack(side.other(), at.mono);
                    }
                    return true;
                }
                TranscriptItem::Fin { dir, at } => {
                    let side = self.side_of(*dir);
                    let at = at.mono;
                    self.item += 1;
                    self.fin(side, at, None);
                    return true;
                }
                TranscriptItem::Gap { dir, len } => {
                    let s = self.side_of(*dir).idx();
                    self.next_seq[s] = self.next_seq[s].wrapping_add((len & 0xFFFF_FFFF) as u32);
                    self.add_comment(format!(
                        "rsh-recorder: {len} bytes {dir:?} not recorded before this packet"
                    ));
                    self.item += 1;
                }
                TranscriptItem::Truncated { reason, .. } => {
                    let c = format!("rsh-recorder: recording truncated ({reason})");
                    self.add_comment(c);
                    self.item += 1;
                }
                TranscriptItem::End { at, kind, detail } => {
                    let (at, kind) = (at.mono, *kind);
                    let detail = detail.clone();
                    self.item = self.t.items.len();
                    self.ended = true;
                    self.end(at, kind, detail.as_deref());
                    return !self.queue.is_empty();
                }
            }
        }
    }
}

impl Iterator for TcpSynth<'_> {
    type Item = SynthPacket;

    fn next(&mut self) -> Option<SynthPacket> {
        loop {
            if let Some(p) = self.queue.pop_front() {
                return Some(p);
            }
            if self.done || !self.step() {
                self.done = true;
                return self.queue.pop_front();
            }
        }
    }
}

/// One UDP datagram to synthesise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub mono: Duration,
    pub dir: Direction,
    /// Remote side.
    pub peer: SocketAddr,
    /// Decoy side.
    pub local: SocketAddr,
    pub payload: bytes::Bytes,
}

/// Synthesises the IP packet of one datagram. `ip_id` is the IPv4 identification to use.
pub fn udp_datagram(d: &Datagram, ttl: u8, ip_id: u16) -> SynthPacket {
    let ep = match d.dir {
        Direction::Inbound => Endpoints::new(d.peer, d.local),
        Direction::Outbound => Endpoints::new(d.local, d.peer),
    };
    let (data, cut) = packet::udp_packet(ep, IpFields { id: ip_id, ttl }, &d.payload);
    SynthPacket {
        mono: d.mono,
        dir: d.dir,
        data,
        comment: cut.then(|| {
            format!(
                "rsh-recorder: datagram of {} bytes cut to fit one IP packet",
                d.payload.len()
            )
        }),
    }
}

/// Merges several time-ordered packet sources into one time-ordered sequence. Ties keep the
/// order of the sources.
pub struct MergeByTime<I: Iterator<Item = SynthPacket>> {
    sources: Vec<std::iter::Peekable<I>>,
}

impl<I: Iterator<Item = SynthPacket>> MergeByTime<I> {
    /// Merges `sources`.
    pub fn new(sources: Vec<I>) -> Self {
        Self {
            sources: sources.into_iter().map(Iterator::peekable).collect(),
        }
    }
}

impl<I: Iterator<Item = SynthPacket>> Iterator for MergeByTime<I> {
    type Item = SynthPacket;

    fn next(&mut self) -> Option<SynthPacket> {
        let mut best: Option<(usize, Duration)> = None;
        for (i, s) in self.sources.iter_mut().enumerate() {
            if let Some(p) = s.peek()
                && best.is_none_or(|(_, t)| p.mono < t)
            {
                best = Some((i, p.mono));
            }
        }
        let (i, _) = best?;
        self.sources.get_mut(i).and_then(Iterator::next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stamp::{Stamp, WallTime};
    use crate::transcript::{StreamId, StreamSpec};
    use bytes::Bytes;
    use rsh_base::ConnInfo;

    fn stamp(ms: u64) -> Stamp {
        Stamp {
            mono: Duration::from_millis(ms),
            wall: WallTime::from_unix_nanos(ms * 1_000_000),
        }
    }

    fn seeds() -> TcpSeeds {
        TcpSeeds {
            isn_client: 0xFFFF_FFF0, // exercises wrap-around
            isn_server: 1000,
            ip_id_client: 1,
            ip_id_server: 2,
        }
    }

    #[test]
    fn handshake_data_and_clean_close() {
        let mut t = Transcript::new(
            StreamId(0),
            StreamSpec::wire(ConnInfo::for_test()),
            stamp(0),
        );
        t.push_data(
            Direction::Inbound,
            stamp(1),
            Bytes::from_static(b"GET / HTTP/1.0\r\n\r\n"),
        );
        t.push_data(Direction::Outbound, stamp(2), Bytes::from(vec![b'x'; 4000]));
        t.items.push(TranscriptItem::Fin {
            dir: Direction::Outbound,
            at: stamp(3),
        });
        t.items.push(TranscriptItem::Fin {
            dir: Direction::Inbound,
            at: stamp(4),
        });
        let cfg = SynthesisConfig::default();
        let pkts: Vec<_> = TcpSynth::new(&t, &cfg, seeds()).collect();
        // SYN, SYN-ACK, ACK, request, 3 response segments (+ 1 delayed ACK after 2, + final
        // ACK), server FIN + ACK, client FIN + ACK.
        let flags: Vec<u8> = pkts.iter().map(|p| p.data[33]).collect();
        assert_eq!(flags[0], tcp_flags::SYN);
        assert_eq!(flags[1], tcp_flags::SYN | tcp_flags::ACK);
        assert_eq!(flags[2], tcp_flags::ACK);
        assert_eq!(flags[3], tcp_flags::ACK | tcp_flags::PSH);
        assert!(flags.iter().filter(|f| **f & tcp_flags::FIN != 0).count() == 2);
        assert!(pkts.windows(2).all(|w| w[0].mono <= w[1].mono));
        assert!(pkts[0].comment.is_some());
    }

    #[test]
    fn peer_reset_emits_rst_from_peer() {
        let mut t = Transcript::new(
            StreamId(0),
            StreamSpec::wire(ConnInfo::for_test()),
            stamp(0),
        );
        t.items.push(TranscriptItem::End {
            at: stamp(5),
            kind: TerminationKind::PeerReset,
            detail: None,
        });
        let cfg = SynthesisConfig::default();
        let pkts: Vec<_> = TcpSynth::new(&t, &cfg, seeds()).collect();
        let last = pkts.last().map(|p| (p.dir, p.data[33]));
        assert_eq!(
            last,
            Some((Direction::Inbound, tcp_flags::RST | tcp_flags::ACK))
        );
    }

    #[test]
    fn merge_orders_by_time() {
        let mk = |ms: u64| SynthPacket {
            mono: Duration::from_millis(ms),
            dir: Direction::Inbound,
            data: vec![],
            comment: None,
        };
        let a = vec![mk(1), mk(4), mk(9)].into_iter();
        let b = vec![mk(2), mk(3), mk(10)].into_iter();
        let out: Vec<u64> = MergeByTime::new(vec![a, b])
            .map(|p| p.mono.as_millis() as u64)
            .collect();
        assert_eq!(out, vec![1, 2, 3, 4, 9, 10]);
    }
}
