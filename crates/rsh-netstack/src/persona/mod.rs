//! The network persona: every externally observable choice of the stack, as data.
//!
//! A [`NetPersona`] describes how one operating system (at one build) behaves on the wire, in
//! the terms operating-system detection measures: initial TTL, DF policy, IP identifier
//! generation per reply class, the SYN-ACK (window, option layout, MSS, window scale,
//! timestamps, ECN), initial sequence numbers, the reply — or silence — to each unusual probe
//! on open and closed ports, ICMP echo and unreachable details, and timers.
//!
//! The stack contains no product knowledge: everything an observer could fingerprint is read
//! from here (rule R1). Personas are meant to be compiled from captures of reference systems;
//! hand-written ones must say so in [`Provenance::Illustrative`].

mod extended;
mod hex;
mod layout;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

pub use extended::{
    CookieWhen, DataAfterClose, FlowLabelRule, FragmentSpec, HalfOpenSpec, Icmp6ErrorSpec,
    Ipv6Behaviour, Ipv6OptionSpec, Ipv6Override, NeighborSpec, OldAckLimit, OverlapPolicy,
    OverlapRules, OverlapWinner, PathMtuSpec, SynCookieSpec, SynDataPolicy, UrgentPointer,
    UrgentSpec,
};
pub use hex::{HexBytes, from_hex, to_hex};
pub(crate) use layout::render_slots as layout_render_slots;
pub use layout::{
    LayoutItem, OptKind, OptionLayout, OptionSlot, OptionValues, Padding, RenderedOptions,
    SackBlocks, SynCondition, SynView,
};

use crate::wire::tcp::TcpFlags;

/// Upper bound on any persona timer, in milliseconds (one hour).
pub const MAX_TIMER_MS: u32 = 3_600_000;
/// Upper bound on per-connection buffers a persona may request (16 MiB).
pub const MAX_BUFFER: u32 = 16 * 1024 * 1024;
/// Upper bound on retransmission schedule lengths.
pub const MAX_SCHEDULE_LEN: usize = 32;

/// How one operating system behaves on the wire.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetPersona {
    /// Identifier, for example `windows-server-2019-default`.
    pub name: String,
    /// Free text.
    #[serde(default)]
    pub description: String,
    /// Where the values come from.
    pub provenance: Provenance,
    /// IP-layer behaviour.
    pub ip: IpBehaviour,
    /// TCP behaviour.
    pub tcp: TcpBehaviour,
    /// ICMP behaviour.
    pub icmp: IcmpBehaviour,
    /// UDP behaviour.
    pub udp: UdpBehaviour,
    /// IPv6 behaviour. Hosts with an IPv6 address need it; absent, the persona serves IPv4
    /// only.
    #[serde(default)]
    pub ipv6: Option<Ipv6Behaviour>,
}

/// Origin of a persona's values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provenance {
    /// Compiled from captures of a reference system in the Golden Lab.
    Captured {
        /// Reference system and build, for example `Windows Server 2019 17763.5458`.
        reference: String,
        /// Identifier of the capture set.
        capture: String,
    },
    /// Written by hand. Not verified against a reference system; never deploy.
    Illustrative {
        /// Why it exists and what it was written from.
        note: String,
    },
}

// ---------------------------------------------------------------------------------------------
// IP layer
// ---------------------------------------------------------------------------------------------

/// The kinds of packet the stack emits. IP-level fields (TTL, DF, IP ID, TOS) can differ per
/// class, because real stacks build them in different code paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyClass {
    /// SYN-ACK of a passive open (including retransmissions).
    SynAck,
    /// Segments of a synchronised connection (data, ACK, FIN, RST on abort).
    Established,
    /// Replies to unusual probes and stray segments on open ports.
    OpenPortReset,
    /// Replies from closed TCP ports.
    ClosedPortReset,
    /// ICMP echo replies.
    IcmpEchoReply,
    /// ICMP errors (port unreachable, administratively prohibited).
    IcmpError,
    /// ICMP timestamp and address-mask replies.
    IcmpInfoReply,
    /// UDP datagrams sent by services.
    Udp,
    /// SYN of an active open.
    ActiveOpen,
    /// Segments other than the SYN-ACK of a connection that is half-open or in TIME-WAIT,
    /// which real stacks send without a socket. Takes the `established` override when the
    /// persona names none for it.
    Minisocket,
}

impl ReplyClass {
    /// Every class, in declaration order.
    pub const ALL: [ReplyClass; 10] = [
        ReplyClass::SynAck,
        ReplyClass::Established,
        ReplyClass::OpenPortReset,
        ReplyClass::ClosedPortReset,
        ReplyClass::IcmpEchoReply,
        ReplyClass::IcmpError,
        ReplyClass::IcmpInfoReply,
        ReplyClass::Udp,
        ReplyClass::ActiveOpen,
        ReplyClass::Minisocket,
    ];

    /// Index into per-class tables.
    pub fn index(self) -> usize {
        self as usize
    }
}

/// IP-layer fields of emitted packets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpBehaviour {
    /// Initial TTL.
    pub ttl: u8,
    /// Don't-fragment policy.
    pub df: DfRule,
    /// Type-of-service policy.
    pub tos: TosRule,
    /// Name of the IP ID generator used when a class does not override it.
    pub ip_id: String,
    /// Named IP ID generators. Classes that name the same generator share its counter, which
    /// is how a shared sequence between TCP and ICMP replies is expressed.
    pub ip_id_generators: BTreeMap<String, IpIdMode>,
    /// Per-class overrides.
    #[serde(default)]
    pub per_class: BTreeMap<ReplyClass, IpOverride>,
    /// Reassembly of fragmented datagrams. Absent: fragments are dropped (with an anomaly).
    #[serde(default)]
    pub fragments: Option<FragmentSpec>,
    /// MTU of the link, at least 68: a longer datagram leaves as fragments without the
    /// don't-fragment bit, and TCP segments are kept within it. Absent: nothing is split for
    /// the link, whatever its size.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// What an ICMP "fragmentation needed" does. Absent: it is ignored.
    #[serde(default)]
    pub path_mtu: Option<PathMtuSpec>,
    /// IP ID generator of datagrams that leave as fragments, which all carry one value.
    /// Absent: that of the reply class.
    #[serde(default)]
    pub fragment_ip_id: Option<String>,
    /// Drop a datagram whose options ask for a source route (Linux with
    /// `accept_source_route` off). An option refused after the source route is then not
    /// reported either: the error would be sent back along the route.
    #[serde(default)]
    pub drop_source_routed: bool,
    /// Answer a datagram with a malformed option by a parameter problem that points at it.
    /// Options are not looked at when neither this nor `drop_source_routed` is set, and are
    /// never repeated in replies.
    #[serde(default)]
    pub report_bad_options: bool,
}

/// Per-class override of IP-level fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpOverride {
    /// Initial TTL.
    #[serde(default)]
    pub ttl: Option<u8>,
    /// Don't-fragment policy.
    #[serde(default)]
    pub df: Option<DfRule>,
    /// Type-of-service policy.
    #[serde(default)]
    pub tos: Option<TosRule>,
    /// IP ID generator name.
    #[serde(default)]
    pub ip_id: Option<String>,
}

/// Don't-fragment bit of an emitted packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DfRule {
    /// Always set.
    Set,
    /// Never set.
    Clear,
    /// Copied from the packet being answered (clear when there is none).
    Echo,
    /// Opposite of the packet being answered (set when there is none).
    Invert,
}

/// Type-of-service byte of an emitted packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TosRule {
    /// Zero.
    Zero,
    /// Copied from the packet being answered.
    Echo,
    /// Copied from the packet being answered with its two ECN bits cleared, as Linux does in
    /// its resets.
    EchoDscp,
    /// A fixed value.
    Fixed(u8),
    /// The type-of-service bits of the packet being answered under the "internetwork control"
    /// precedence: `(tos & 0x1e) | 0xc0`, as Linux builds its ICMP errors.
    InternetControl,
}

/// How an IP ID generator produces values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpIdMode {
    /// Always zero.
    Zero,
    /// Always `value`.
    Constant {
        /// The value.
        value: u16,
    },
    /// One counter for every destination, incremented by `step` per packet.
    Incremental {
        /// Increment per packet.
        step: u16,
        /// First value; random when absent.
        #[serde(default)]
        start: Option<u16>,
    },
    /// Like `incremental`, but the counter is written in little-endian (host) byte order, so
    /// that on the wire it appears to grow by multiples of 256.
    IncrementalHostOrder {
        /// Increment per packet.
        step: u16,
        /// First value; random when absent.
        #[serde(default)]
        start: Option<u16>,
    },
    /// A counter per destination: `buckets` counters selected by a keyed hash of the
    /// destination address, each starting at a random value.
    PerDestination {
        /// Increment per packet.
        step: u16,
        /// Number of hash buckets (bounded memory).
        buckets: u16,
    },
    /// Uniformly random per packet.
    Random,
    /// A counter that grows by a random amount in `1..=max` per packet.
    RandomIncrement {
        /// Largest increment.
        max: u16,
    },
    /// Copies the IP ID of the packet being answered (zero when there is none).
    Echo,
    /// A counter per destination bucket that grows by one, plus a random number of up to as
    /// many clock ticks as have passed since the bucket was last used (Linux).
    PerDestinationTicks {
        /// Ticks per second of the clock that bounds the random part.
        hz: u32,
        /// Number of hash buckets (bounded memory).
        buckets: u16,
    },
    /// A counter per flow (destination address and ports), each starting at a random value,
    /// as a stack that keeps the counter in the socket shows it.
    PerFlow {
        /// Increment per packet.
        step: u16,
        /// Number of hash buckets (bounded memory).
        buckets: u16,
    },
}

// ---------------------------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------------------------

/// TCP behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpBehaviour {
    /// Initial sequence number generation.
    pub isn: IsnSpec,
    /// Timestamp option clock.
    pub timestamps: TimestampClock,
    /// SYN-ACK of a passive open.
    pub syn_ack: SynAckSpec,
    /// How odd SYNs to open ports are treated.
    pub syn_validation: SynValidation,
    /// Segments dropped for their options before the port or the connection is looked at
    /// (default: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option_filter: Option<OptionFilter>,
    /// Replies to non-SYN probes on open (listening) ports.
    pub open_port: OpenPortProbes,
    /// Replies to probes on closed ports.
    pub closed_port: ClosedPortProbes,
    /// Listen backlog: established-but-unaccepted plus half-open connections per listener.
    pub backlog: u16,
    /// Reply to a SYN that finds the backlog full.
    pub on_backlog_full: ProbeReply,
    /// Behaviour of synchronised connections.
    pub connection: ConnectionSpec,
    /// SYN sent by an active open.
    pub active_open: ActiveOpenSpec,
    /// Data carried by a SYN to an open port (default: discarded).
    #[serde(default)]
    pub syn_data: SynDataPolicy,
    /// SYN cookies (default: none; excess SYNs are dropped by the limits).
    #[serde(default)]
    pub syn_cookies: Option<SynCookieSpec>,
}

/// Initial sequence number generation pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum IsnSpec {
    /// Uniformly random per connection.
    Random,
    /// RFC 6528: a clock ticking at `clock_hz` plus a keyed hash of the connection 4-tuple.
    HashedClock {
        /// Clock rate in increments per second.
        clock_hz: u32,
    },
    /// A global counter advanced by `step` per connection and by `clock_hz` per second.
    Counter {
        /// Increment per connection.
        step: u32,
        /// Increment per second.
        clock_hz: u32,
    },
    /// A global counter advanced by a random multiple of `multiple_of` in `min..=max` per
    /// connection.
    RandomIncrement {
        /// Smallest increment.
        min: u32,
        /// Largest increment.
        max: u32,
        /// Increments are rounded down to a multiple of this (1 for none).
        multiple_of: u32,
    },
    /// Always `value`.
    Constant {
        /// The value.
        value: u32,
    },
}

/// Clock behind the timestamp option's TSval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampClock {
    /// Ticks per second. Zero makes every TSval zero.
    pub hz: u32,
    /// Origin of the clock.
    pub offset: TsOffset,
}

/// Origin of the TSval clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsOffset {
    /// Ticks since the host booted (reveals uptime, as many stacks do).
    Uptime,
    /// Uptime plus one random offset per host.
    RandomPerHost,
    /// Uptime plus a keyed hash of the address pair.
    RandomPerPeer,
    /// Uptime plus a random offset per connection.
    RandomPerConnection,
}

/// What the SYN-ACK of a passive open looks like.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynAckSpec {
    /// Window field.
    pub window: WindowRule,
    /// Window-scale shift advertised (when the layout emits the option).
    pub window_scale: u8,
    /// MSS advertised.
    pub mss: MssRule,
    /// Option layout, conditional on what the SYN offered.
    pub options: OptionLayout,
    /// TSecr of the SYN-ACK.
    pub tsecr: TsEcrRule,
    /// Reply to an ECN-setup SYN.
    pub ecn: EcnSpec,
    /// Header oddities.
    #[serde(default)]
    pub quirks: ReplyQuirks,
    /// Retransmission of an unacknowledged SYN-ACK.
    pub retransmit: RetransmitSchedule,
}

/// Window field of the SYN-ACK.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum WindowRule {
    /// A fixed value.
    Fixed {
        /// The value.
        value: u16,
    },
    /// A multiple of an MSS (capped at 65535).
    MssMultiple {
        /// Multiplier.
        multiplier: u16,
        /// Which MSS.
        source: MssSource,
        /// Value when the SYN carried no MSS.
        fallback: u16,
    },
    /// The largest whole number of full segments that does not exceed `limit`: the segment
    /// is the advertised MSS, less the 12 bytes of the timestamp option when the SYN offered
    /// timestamps.
    WholeSegments {
        /// Upper bound in bytes (Linux: 65535).
        limit: u16,
    },
    /// The first case whose condition matches the SYN, else `default`.
    Table {
        /// Cases in order.
        cases: Vec<WindowCase>,
        /// Value when no case matches.
        default: u16,
    },
}

/// One case of [`WindowRule::Table`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowCase {
    /// Condition on the SYN.
    pub when: SynCondition,
    /// Window value.
    pub value: u16,
}

/// Which MSS a window multiple is based on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MssSource {
    /// The MSS the peer offered.
    Peer,
    /// The MSS this side will send with: min(own, peer).
    Effective,
}

/// MSS advertised in the SYN-ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MssRule {
    /// Own MSS.
    pub value: u16,
    /// Advertise min(own, peer) instead of own.
    #[serde(default)]
    pub clamp_to_peer: bool,
}

/// TSecr of a SYN-ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsEcrRule {
    /// Echo the SYN's TSval.
    Echo,
    /// Zero.
    Zero,
}

/// Reply to an ECN-setup SYN (ECE and CWR set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcnSpec {
    /// Subset of `CE` added to the SYN-ACK flags (`"E"` for RFC 3168, `""` for no ECN).
    pub setup_reply: TcpFlags,
    /// Mark data segments ECT(0) when ECN was negotiated.
    #[serde(default)]
    pub mark_data_ect: bool,
    /// An ECN-setup SYN whose IP header already carries an ECN codepoint gets no ECN.
    #[serde(default)]
    pub refuse_ect_syn: bool,
    /// Data marked CE is answered with ECE on every segment until the peer sends CWR
    /// (RFC 3168 §6.1.3). Off: congestion marks are ignored.
    #[serde(default)]
    pub echo_congestion: bool,
    /// A CWR on data that arrives a second time, ending where the last acknowledgment did or
    /// later, ends that echo as one on new data does (Linux). Off: it says nothing.
    #[serde(default)]
    pub cwr_on_repeated_data: bool,
    /// An ECE from the peer cuts the congestion window to this percentage, once per window,
    /// and the next new data carries CWR (RFC 3168 §6.1.2). Absent: ECE is ignored.
    #[serde(default)]
    pub window_on_echo_percent: Option<u8>,
    /// Retransmitted data leaves without ECT (RFC 3168 §6.1.5).
    #[serde(default)]
    pub retransmissions_not_ect: bool,
}

/// Oddities of an emitted TCP header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyQuirks {
    /// Value of the four bits between data offset and CWR (reserved bits and NS).
    #[serde(default)]
    pub x2: u8,
    /// Urgent pointer when URG is not set.
    #[serde(default)]
    pub urgent: UrgentRule,
}

/// Urgent pointer of an emitted segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrgentRule {
    /// Zero.
    #[default]
    Zero,
    /// Copied from the segment being answered.
    Echo,
    /// A fixed value.
    Fixed(u16),
}

/// Retransmission of a SYN or SYN-ACK.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetransmitSchedule {
    /// Waits in milliseconds. With `n` entries there are `n - 1` retransmissions: wait
    /// `timeouts_ms[0]` after the first transmission, retransmit, wait `timeouts_ms[1]`, …,
    /// and give up after the last wait.
    pub timeouts_ms: Vec<u32>,
    /// What happens when the schedule is exhausted.
    pub on_exhausted: Exhausted,
}

/// What a stack does when it gives up on a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exhausted {
    /// Forget the connection silently.
    Silent,
    /// Send a reset.
    Reset,
}

/// Treatment of odd SYNs on open ports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynValidation {
    /// SYN whose options area is malformed (bad length byte).
    pub malformed_options: MalformedPolicy,
    /// A known option of the wrong size is passed over rather than making the SYN malformed:
    /// `malformed_options` then applies only to a length byte that cannot be followed.
    #[serde(default)]
    pub ignore_wrong_sized_options: bool,
    /// Largest window-scale shift honoured (RFC 7323: 14).
    pub max_window_scale: u8,
    /// Peer MSS values below this are raised to it.
    pub min_peer_mss: u16,
    /// MSS assumed when the SYN carries none.
    pub default_peer_mss: u16,
    /// An MSS option of value 0 counts as none (Linux); off, it is raised to
    /// `min_peer_mss` like any small value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub zero_mss_is_absent: bool,
}

impl SynValidation {
    /// The MSS a peer's option of value `offered` stands for.
    pub(crate) fn offered_mss(&self, offered: Option<u16>) -> Option<u16> {
        offered.filter(|&mss| mss != 0 || !self.zero_mss_is_absent)
    }
}

/// A pass over the options of every segment before it reaches a port or a connection: what it
/// refuses gets no answer of any kind, not even a reset. Linux makes it looking for the
/// authentication options when no key is configured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionFilter {
    /// The pass ends when fewer bytes than this are left, counted from an option's kind byte.
    pub min_remaining: u8,
    /// Option kinds that get the segment dropped (19: MD5 signature, 29: authentication).
    #[serde(default)]
    pub drop_kinds: Vec<u8>,
    /// Drop a segment with an option whose length is below two or runs past the header.
    #[serde(default)]
    pub drop_bad_length: bool,
}

impl OptionFilter {
    /// Whether a segment with this options area is dropped.
    pub fn refuses(&self, options: &[u8]) -> bool {
        let mut rest = options;
        while rest.len() >= usize::from(self.min_remaining).max(1) {
            let Some((&kind, after)) = rest.split_first() else {
                break;
            };
            match kind {
                0 => break,
                1 => rest = after,
                _ => {
                    let length = after.first().map_or(0, |&n| usize::from(n));
                    let Some(next) = (length >= 2).then(|| rest.get(length..)).flatten() else {
                        return self.drop_bad_length;
                    };
                    if self.drop_kinds.contains(&kind) {
                        return true;
                    }
                    rest = next;
                }
            }
        }
        false
    }
}

/// Treatment of a SYN with malformed options.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MalformedPolicy {
    /// Use what parsed and open the connection.
    Accept,
    /// Drop the SYN.
    Silent,
    /// Answer with this reply and open nothing.
    Reply(TcpReply),
}

/// Reply to a probe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeReply {
    /// No reply.
    Silent,
    /// This reply.
    Reply(TcpReply),
    /// Treat the segment as a connection-opening SYN (only for classes with SYN set, on open
    /// ports).
    Handshake,
}

/// A stateless TCP reply.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpReply {
    /// Flags.
    pub flags: TcpFlags,
    /// Sequence number.
    pub seq: SeqRule,
    /// Acknowledgment number.
    pub ack: AckRule,
    /// Window field.
    pub window: u16,
    /// Options, in order (conditions are not evaluated; values come from the SYN-ACK spec
    /// and the timestamp clock).
    #[serde(default)]
    pub options: Vec<OptionSlot>,
    /// Padding of the options area.
    #[serde(default)]
    pub padding: Padding,
    /// Payload (some stacks put text in resets).
    #[serde(default)]
    pub data: HexBytes,
    /// Header oddities.
    #[serde(default)]
    pub quirks: ReplyQuirks,
    /// IP-level overrides for this reply.
    #[serde(default)]
    pub ip: IpOverride,
}

/// Sequence number of a stateless reply, relative to the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeqRule {
    /// Zero.
    Zero,
    /// The probe's acknowledgment number.
    ProbeAck,
    /// The probe's acknowledgment number plus one.
    ProbeAckPlus1,
    /// A random value.
    Random,
    /// A fresh initial sequence number from the ISN generator.
    Isn,
}

/// Acknowledgment number of a stateless reply, relative to the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckRule {
    /// Zero.
    Zero,
    /// The probe's sequence number.
    ProbeSeq,
    /// The probe's sequence number plus one.
    ProbeSeqPlus1,
    /// RFC 9293: the probe's sequence number plus its length (payload, SYN and FIN).
    ProbeSeqPlusLen,
    /// The probe's acknowledgment number.
    ProbeAck,
    /// A random value.
    Random,
}

/// Replies to non-SYN probes on a listening port with no matching connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenPortProbes {
    /// SYN with FIN (for example SYN+FIN+URG+PSH).
    pub syn_fin: ProbeReply,
    /// SYN with ACK.
    pub syn_ack: ProbeReply,
    /// No flag set.
    pub null: ProbeReply,
    /// ACK (possibly with PSH, URG or FIN) without SYN or RST.
    pub ack: ProbeReply,
    /// FIN without ACK (and not FIN+PSH+URG).
    pub fin: ProbeReply,
    /// FIN+PSH+URG without ACK.
    pub xmas: ProbeReply,
    /// Any other combination without RST.
    pub other: ProbeReply,
}

/// Replies to probes on a closed port.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedPortProbes {
    /// SYN.
    pub syn: ProbeReply,
    /// SYN with FIN.
    pub syn_fin: ProbeReply,
    /// SYN with ACK.
    pub syn_ack: ProbeReply,
    /// No flag set.
    pub null: ProbeReply,
    /// ACK without SYN or RST.
    pub ack: ProbeReply,
    /// FIN without ACK.
    pub fin: ProbeReply,
    /// FIN+PSH+URG without ACK.
    pub xmas: ProbeReply,
    /// Any other combination without RST.
    pub other: ProbeReply,
}

/// Classification of a segment that matches no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeClass {
    /// SYN only (ECE, CWR, PSH, URG allowed).
    Syn,
    /// SYN and FIN.
    SynFin,
    /// SYN and ACK.
    SynAck,
    /// No flag.
    Null,
    /// ACK without SYN.
    Ack,
    /// FIN alone (PSH allowed).
    Fin,
    /// FIN, PSH and URG.
    Xmas,
    /// RST set: never answered.
    Rst,
    /// Anything else.
    Other,
}

impl ProbeClass {
    /// Classifies a flag byte.
    pub fn of(flags: TcpFlags) -> ProbeClass {
        let syn = flags.any(TcpFlags::SYN);
        let ack = flags.any(TcpFlags::ACK);
        let fin = flags.any(TcpFlags::FIN);
        let rst = flags.any(TcpFlags::RST);
        let core = flags.0 & !(TcpFlags::ECE | TcpFlags::CWR);
        if rst {
            ProbeClass::Rst
        } else if syn && fin {
            ProbeClass::SynFin
        } else if syn && ack {
            ProbeClass::SynAck
        } else if syn {
            ProbeClass::Syn
        } else if ack {
            ProbeClass::Ack
        } else if core == 0 {
            ProbeClass::Null
        } else if core == TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG {
            ProbeClass::Xmas
        } else if fin && core & TcpFlags::URG == 0 {
            ProbeClass::Fin
        } else {
            ProbeClass::Other
        }
    }
}

impl OpenPortProbes {
    /// Reply for `class`; `None` for SYN (handled by the handshake) and RST (never answered).
    pub fn get(&self, class: ProbeClass) -> Option<&ProbeReply> {
        match class {
            ProbeClass::SynFin => Some(&self.syn_fin),
            ProbeClass::SynAck => Some(&self.syn_ack),
            ProbeClass::Null => Some(&self.null),
            ProbeClass::Ack => Some(&self.ack),
            ProbeClass::Fin => Some(&self.fin),
            ProbeClass::Xmas => Some(&self.xmas),
            ProbeClass::Other => Some(&self.other),
            ProbeClass::Syn | ProbeClass::Rst => None,
        }
    }
}

impl ClosedPortProbes {
    /// Reply for `class`; `None` for RST.
    pub fn get(&self, class: ProbeClass) -> Option<&ProbeReply> {
        match class {
            ProbeClass::Syn => Some(&self.syn),
            ProbeClass::SynFin => Some(&self.syn_fin),
            ProbeClass::SynAck => Some(&self.syn_ack),
            ProbeClass::Null => Some(&self.null),
            ProbeClass::Ack => Some(&self.ack),
            ProbeClass::Fin => Some(&self.fin),
            ProbeClass::Xmas => Some(&self.xmas),
            ProbeClass::Other => Some(&self.other),
            ProbeClass::Rst => None,
        }
    }
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// How the receive window of a scaled connection grows while data arrives (Linux's
/// `rcv_ssthresh` and receive memory).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowGrowth {
    /// Each full segment received raises the limit by this many of its lengths.
    pub per_segment: u8,
    /// The limit's maximum in bytes.
    pub ceiling: u32,
    /// Room for data the application has not read, in bytes: the window is never larger than
    /// what is left of it.
    pub capacity: u32,
    /// Shorter segments leave the limit as it is.
    #[serde(default)]
    pub min_segment: u16,
    /// Each full segment is acknowledged at once, however many quick acknowledgments have
    /// been used up (Linux, while its window may still grow).
    #[serde(default)]
    pub quick_ack: bool,
}

/// Behaviour of synchronised connections.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionSpec {
    /// Receive buffer in bytes: the basis of the advertised window after the handshake.
    pub rcv_buffer: u32,
    /// Send buffer in bytes.
    pub snd_buffer: u32,
    /// Growth of the advertised window beyond the SYN-ACK's (default: the window is what is
    /// left of `rcv_buffer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_growth: Option<WindowGrowth>,
    /// Initial congestion window in segments.
    pub initial_cwnd_segments: u16,
    /// Retransmission timeout bounds.
    pub rto: RtoSpec,
    /// Retransmissions of one segment before giving up.
    pub max_retransmits: u8,
    /// What happens when retransmissions or keep-alive probes are exhausted.
    pub on_retransmit_exhausted: Exhausted,
    /// Delayed-ACK timeout in milliseconds (0 acknowledges immediately).
    pub delayed_ack_ms: u32,
    /// Acknowledge at least every this many full segments.
    pub ack_every_segments: u8,
    /// Keep-alive, when enabled.
    #[serde(default)]
    pub keepalive: Option<KeepaliveSpec>,
    /// TIME-WAIT duration in milliseconds.
    pub time_wait_ms: u32,
    /// FIN-WAIT-2 timeout in milliseconds once the application has closed.
    pub fin_wait2_timeout_ms: u32,
    /// What closing with unread received data sends.
    pub close_with_unread_data: CloseAction,
    /// Answer in-window RST/SYN with a challenge ACK (RFC 5961) instead of acting on them.
    pub challenge_ack: bool,
    /// Options carried by segments of a synchronised connection; conditions are evaluated on
    /// what was negotiated.
    pub segment_options: OptionLayout,
    /// Flags of the reset sent when a synchronised connection is aborted (for example `"AR"`).
    pub reset_flags: TcpFlags,
    /// Window field of resets sent on a synchronised connection.
    pub reset_window: u16,
    /// What wins where received segments overlap out-of-order data (default `first`).
    #[serde(default)]
    pub reassembly: OverlapPolicy,
    /// Use the peer's SACK blocks in fast recovery: retransmit the holes they reveal, one per
    /// duplicate or partial acknowledgment (default: only the first unacknowledged segment is
    /// retransmitted). Sending SACK blocks is a matter of `segment_options` (`sack_blocks`).
    #[serde(default)]
    pub sack_recovery: bool,
    /// Where SACK recovery is not used, recover as NewReno does (RFC 6582): further
    /// duplicates let new data out, and each partial acknowledgment retransmits the next
    /// segment (default off: the third duplicate retransmits one segment and that is all).
    #[serde(default)]
    pub newreno: bool,
    /// Nagle's algorithm: hold a segment shorter than the MSS while data is unacknowledged
    /// (default off: data is sent as soon as windows allow).
    #[serde(default)]
    pub nagle: bool,
    /// Under `nagle`, a short segment is held only while an earlier short one is
    /// unacknowledged (Minshall's variant, Linux), not while anything at all is.
    #[serde(default)]
    pub nagle_minshall: bool,
    /// Window of a connection without window scaling: it starts from the SYN-ACK's, never
    /// grows past it, keeps its value until it can grow by a whole segment, and is a whole
    /// number of the peer's segments when it does change (Linux).
    #[serde(default)]
    pub unscaled_window_in_segments: bool,
    /// Urgent data.
    #[serde(default)]
    pub urgent: UrgentSpec,
    /// What new data gets once the application has closed the connection (default: it is
    /// acknowledged and left unread).
    #[serde(default)]
    pub data_after_close: DataAfterClose,
    /// How old an acknowledgment number may be before its segment is dropped with a challenge
    /// ACK (default: any age is accepted).
    #[serde(default)]
    pub old_ack_limit: OldAckLimit,
    /// Replies of a half-open connection (SYN-RECEIVED, passive open) to anything but the
    /// final ACK.
    #[serde(default)]
    pub half_open: HalfOpenSpec,
    /// Data or a FIN beyond the peer's FIN, in CLOSE-WAIT, CLOSING and LAST-ACK, gets no
    /// reply (default: it is acknowledged).
    #[serde(default)]
    pub ignore_data_after_fin: bool,
    /// In TIME-WAIT an RST inside the window that is not exact is dropped without a challenge
    /// ACK (default: as in the other synchronised states).
    #[serde(default)]
    pub silent_rst_in_time_wait: bool,
    /// Keep segments within half of the largest window the peer has offered (the sender side
    /// silly window avoidance of RFC 9293 §3.8.6.2.1); a peer whose largest window is at most
    /// this many bytes gets segments up to that whole window. Absent (the default), only the
    /// MSS bounds a segment.
    #[serde(default)]
    pub half_window_segments_above: Option<u32>,
    /// Data segments acknowledged at once when a connection starts, and again after it has
    /// been idle for longer than the retransmission timeout ("quick ACK" mode); afterwards
    /// the delayed-ACK rules apply. 0 (the default): they apply from the start.
    #[serde(default)]
    pub quick_acks: u8,
    /// A segment with PSH that is shorter than the peer's full segment (the longest it has
    /// sent, at least 536 bytes), whose data the application has read is acknowledged at once rather
    /// than when the delayed-ACK timer fires.
    #[serde(default)]
    pub ack_on_read: bool,
    /// Once the application sends within `delayed_ack_ms` of data arriving, acknowledgments
    /// wait for the delayed-ACK timer, to ride on the replies; a timer that fires ends this.
    #[serde(default)]
    pub interactive_ack: bool,
    /// At most one acknowledgment per this many milliseconds answers segments that are out of
    /// the window and carry neither data nor a FIN, an RST or SYN inside the window, or an impossible
    /// acknowledgment number; a SYN-ACK is resent to a repeated SYN no more often either.
    /// 0 (the default): no limit.
    #[serde(default)]
    pub invalid_ack_interval_ms: u32,
    /// A segment acknowledging data never sent is dropped without a reply (default: it is
    /// answered with an ACK).
    #[serde(default)]
    pub ignore_unsent_ack: bool,
    /// On SACK connections the first timeout of a flight only sends the newest segment again,
    /// without backing off (a tail loss probe).
    #[serde(default)]
    pub tail_loss_probe: bool,
    /// Added to the two round trips before a tail loss probe while more than one segment is
    /// in flight (timer granularity).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub probe_floor_ms: u32,
    /// Set PSH on every this many full segments of a long write, the number also bounded by
    /// half the largest window the peer has offered. 0 (the default): only the segment that
    /// ends the queued data carries PSH.
    #[serde(default)]
    pub push_every_segments: u8,
    /// Report data received twice in the first SACK block (RFC 2883).
    #[serde(default)]
    pub dsack: bool,
    /// The reset of an abort carries the current receive window instead of `reset_window`.
    #[serde(default)]
    pub reset_window_current: bool,
    /// The reset an application causes (abort, or close with unread data) carries the
    /// options of the connection's segments, as does the one of a keep-alive timeout.
    #[serde(default)]
    pub reset_with_options: bool,
    /// Giving up on unanswered keep-alive probes sends a reset even when
    /// `on_retransmit_exhausted` says nothing is sent.
    #[serde(default)]
    pub keepalive_timeout_resets: bool,
    /// The peer's FIN on an established connection is not acknowledged at once: the
    /// acknowledgment waits for the delayed-ACK timer, so that the application's own FIN or
    /// data usually carries it.
    #[serde(default)]
    pub delay_fin_ack: bool,
    /// ICMP errors, as `[type, code]`, that remove a half-open connection when they quote its
    /// SYN-ACK (none: errors leave it alone).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub half_open_icmp_aborts: Vec<[u8; 2]>,
    /// The same for ICMPv6 errors over IPv6.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub half_open_icmp6_aborts: Vec<[u8; 2]>,
    /// Data in flight when the peer closes its window is retransmitted on timeout, as it
    /// stands, rather than replaced by window probes.
    #[serde(default)]
    pub retransmit_into_zero_window: bool,
    /// Recovery is undone when an acknowledgment echoes a timestamp older than the first
    /// retransmission: the original arrived after all (RFC 3522, Linux).
    #[serde(default)]
    pub undo_spurious_recovery: bool,
    /// The congestion window grows by what an acknowledgment newly covers (Linux), in slow
    /// start and in congestion avoidance, not once for each acknowledgment (RFC 5681).
    #[serde(default)]
    pub window_grows_by_acked: bool,
    /// A segment that starts inside the receive window is taken whole, even where it ends
    /// past it (Linux).
    #[serde(default)]
    pub accept_straddling_window: bool,
    /// Data written after the connection sent nothing for longer than its retransmission
    /// timeout starts from the initial congestion window again: the window is halved once for
    /// each timeout of silence, down to the initial one (Linux `tcp_slow_start_after_idle`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slow_start_after_idle: bool,
    /// A reset at the right edge of the out-of-order data held (the end of the last SACK
    /// block) closes the connection as an exact one does (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reset_at_sack_edge: bool,
    /// Once the peer's FIN has been taken and until the connection closes, a reset one byte
    /// before the byte expected closes it too (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reset_after_peer_fin: bool,
    /// A FIN counts in the SACK block of data held ahead of a hole, and a FIN received again
    /// is reported as a duplicate (RFC 2883).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sack_covers_fin: bool,
    /// Queued data is not cut to fit what is left of the peer's window, even with nothing in
    /// flight: it waits until a whole segment fits, or for the persist timer, which then sends
    /// what fits (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hold_window_limited: bool,
    /// The FIN travels on the last data segment when data is still unsent as the application
    /// closes and the peer's window takes both; off, it always leaves alone. An application
    /// closing right after it wrote behaves as one that wrote earlier: what could be sent at
    /// once went without the FIN (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fin_on_last_data: bool,
    /// A retransmission sends segments as they were first sent, never with data not sent
    /// before, one for each timeout, and the loss probe repeats the last segment sent; off,
    /// what is unacknowledged is cut again into full segments (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retransmit_as_sent: bool,
    /// With `retransmit_as_sent`: a retransmitted segment shorter than the MSS takes the
    /// following ones, and the FIN, with it while all of them fit (Linux
    /// `tcp_retrans_collapse`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retransmit_collapse: bool,
    /// A segment received before whose data or FIN ends where the last acknowledgment did
    /// moves the timestamp to echo, unless the connection is in TIME-WAIT (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ts_recent_from_duplicates: bool,
}

/// Retransmission timeout bounds (RFC 6298).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RtoSpec {
    /// Initial RTO in milliseconds.
    pub initial_ms: u32,
    /// Lower bound.
    pub min_ms: u32,
    /// Upper bound.
    pub max_ms: u32,
    /// The variance term of the timeout (four times RTTVAR) is at least this many
    /// milliseconds; Linux uses its minimum RTO here, so the timeout never comes closer than
    /// that to the smoothed round-trip time.
    #[serde(default)]
    pub variance_min_ms: u32,
    /// The handshake gives the first round-trip time sample (unless the SYN or SYN-ACK was
    /// sent again), so the first data already has a measured timeout.
    #[serde(default)]
    pub sample_handshake: bool,
}

/// Keep-alive probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepaliveSpec {
    /// Idle time before the first probe.
    pub idle_ms: u32,
    /// Time between unanswered probes.
    pub interval_ms: u32,
    /// Unanswered probes before giving up.
    pub probes: u8,
    /// Probes carry one garbage byte (BSD style) rather than none.
    pub probe_byte: bool,
}

/// What `close` sends when unread data remains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseAction {
    /// A normal FIN.
    Fin,
    /// A reset (RFC 2525 §2.17).
    Reset,
}

/// SYN of an active open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveOpenSpec {
    /// Window field.
    pub window: u16,
    /// Rule for the window field instead of `window`, evaluated with the advertised MSS and
    /// without the deduction for timestamps (Linux offers whole segments of the MSS of its
    /// SYN, which differs between IPv4 and IPv6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_rule: Option<WindowRule>,
    /// Options in order (MSS and window scale take the SYN-ACK spec's values).
    pub options: Vec<OptionSlot>,
    /// Padding.
    #[serde(default)]
    pub padding: Padding,
    /// Request ECN (send ECE and CWR).
    #[serde(default)]
    pub ecn_setup: bool,
    /// SYN retransmission.
    pub retransmit: RetransmitSchedule,
}

// ---------------------------------------------------------------------------------------------
// ICMP and UDP
// ---------------------------------------------------------------------------------------------

/// ICMP behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IcmpBehaviour {
    /// Echo replies.
    pub echo: EchoSpec,
    /// Destination-unreachable messages.
    pub unreachable: UnreachableSpec,
    /// Answer timestamp requests.
    #[serde(default)]
    pub timestamp_reply: bool,
    /// Answer address-mask requests with this mask.
    #[serde(default)]
    pub address_mask_reply: Option<Ipv4Addr>,
    /// Answer packets of an unhandled IP protocol with ICMP protocol unreachable.
    pub protocol_unreachable: bool,
    /// Protocol numbers that are taken without a word, however `protocol_unreachable` says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub silent_protocols: Vec<u8>,
}

/// Echo replies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EchoSpec {
    /// Answer echo requests at all.
    pub respond: bool,
    /// Answer requests whose code is not zero.
    pub respond_to_nonzero_code: bool,
    /// Code of the reply.
    pub code: CodeRule,
    /// Payload of the reply.
    pub payload: PayloadRule,
    /// Requests with more payload than this are not answered.
    #[serde(default)]
    pub max_request_payload: Option<u16>,
    /// Rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
}

/// ICMP code of a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeRule {
    /// Zero.
    Zero,
    /// Copied from the request.
    Echo,
    /// A fixed value.
    Fixed(u8),
}

/// Payload of an echo reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadRule {
    /// Copied from the request.
    Echo,
    /// Copied, cut to `max` bytes.
    Truncate {
        /// Maximum length.
        max: u16,
    },
    /// Same length, zero-filled.
    Zero,
    /// Empty.
    Empty,
}

/// Destination-unreachable messages (UDP closed ports, filtered ports).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreachableSpec {
    /// How much of the offending datagram is quoted.
    pub quote: QuoteRule,
    /// The four "unused" bytes after the checksum.
    pub unused: u32,
    /// Treatment of the quoted datagram's fields.
    pub returned: ReturnedRules,
    /// Rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
}

/// How much of the offending datagram an ICMP error quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuoteRule {
    /// The IP header plus `bytes` bytes of payload (RFC 792: 8).
    HeaderPlus {
        /// Payload bytes quoted.
        bytes: u16,
    },
    /// As much as fits in an ICMP packet of `max_reply_len` bytes in total (RFC 1812: 576).
    UpTo {
        /// Maximum total length of the ICMP packet, IP header included.
        max_reply_len: u16,
    },
}

/// Treatment of fields of the datagram quoted in an ICMP error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnedRules {
    /// IP total length.
    pub total_length: FieldRule16,
    /// IP identifier.
    pub id: FieldRule16,
    /// IP header checksum.
    pub ip_checksum: ChecksumRule,
    /// UDP checksum.
    pub udp_checksum: ChecksumRule,
    /// Quoted payload bytes.
    pub payload: PayloadIntegrity,
}

/// Treatment of a 16-bit field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRule16 {
    /// Unchanged.
    Echo,
    /// Bytes swapped.
    ByteSwapped,
    /// Zero.
    Zero,
    /// A fixed value.
    Fixed(u16),
    /// Value plus this amount (wrapping).
    Add(i32),
}

/// Treatment of a quoted checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumRule {
    /// Unchanged from the offending datagram.
    Echo,
    /// Zero.
    Zero,
    /// Recomputed over the (possibly altered) quoted header.
    Recompute,
    /// Deliberately wrong (the correct value with all bits inverted).
    Invalid,
}

/// Treatment of quoted payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadIntegrity {
    /// Unchanged.
    Echo,
    /// Zeroed.
    Zero,
}

/// A token bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Bucket depth.
    pub burst: u32,
    /// Tokens added per second.
    pub per_second: u32,
    /// One bucket overall, or one per destination.
    pub scope: RateScope,
}

/// Scope of a rate limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateScope {
    /// One bucket for every destination.
    Global,
    /// One bucket per destination (hashed into a bounded table).
    PerDestination,
}

/// UDP behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpBehaviour {
    /// Datagram to a closed port.
    pub closed_port: UdpClosedReply,
}

/// Reply to a datagram for a closed UDP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpClosedReply {
    /// ICMP port unreachable.
    PortUnreachable,
    /// Nothing.
    Silent,
}

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

/// A persona that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("persona {persona}: {problem}")]
pub struct PersonaError {
    /// Persona name.
    pub persona: String,
    /// What is wrong.
    pub problem: String,
}

impl NetPersona {
    /// The MSS assumed for a peer at `peer` that names none.
    pub(crate) fn default_peer_mss(&self, peer: std::net::IpAddr) -> u16 {
        let six = self
            .ipv6
            .as_ref()
            .filter(|_| peer.is_ipv6())
            .and_then(|v| v.default_peer_mss);
        six.unwrap_or(self.tcp.syn_validation.default_peer_mss)
    }

    /// The MSS values a SYN cookie sent to `peer` encodes.
    pub(crate) fn cookie_mss_table<'a>(
        &'a self,
        peer: std::net::IpAddr,
        spec: &'a SynCookieSpec,
    ) -> &'a [u16] {
        self.ipv6
            .as_ref()
            .filter(|_| peer.is_ipv6())
            .and_then(|v| v.cookie_mss_table.as_deref())
            .unwrap_or(&spec.mss_table)
    }

    /// Checks internal consistency and bounds. The stack refuses unvalidated personas.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let err = |problem: String| PersonaError {
            persona: self.name.clone(),
            problem,
        };
        let ip = &self.ip;
        if ip.mtu.is_some_and(|m| m < 68) || ip.path_mtu.is_some_and(|p| p.min_mtu < 68) {
            return Err(err("an IPv4 MTU is at least 68".into()));
        }
        if let Some(g) = &ip.fragment_ip_id
            && !ip.ip_id_generators.contains_key(g)
        {
            return Err(err(format!("unknown IP ID generator {g:?}")));
        }
        if !ip.ip_id_generators.contains_key(&ip.ip_id) {
            return Err(err(format!("unknown IP ID generator {:?}", ip.ip_id)));
        }
        for (name, mode) in &ip.ip_id_generators {
            if let IpIdMode::PerDestination { buckets, .. } = mode
                && (*buckets == 0 || *buckets > 16_384)
            {
                return Err(err(format!("generator {name}: buckets must be 1..=16384")));
            }
            if let IpIdMode::PerDestinationTicks { buckets, .. } | IpIdMode::PerFlow { buckets, .. } =
                mode
                && (*buckets == 0 || *buckets > 16_384)
            {
                return Err(err(format!("generator {name}: buckets must be 1..=16384")));
            }
            if let IpIdMode::PerDestinationTicks { hz, .. } = mode
                && *hz > 1_000_000
            {
                return Err(err(format!("generator {name}: hz above 1 MHz")));
            }
            if let IpIdMode::RandomIncrement { max: 0 } = mode {
                return Err(err(format!("generator {name}: max must be positive")));
            }
        }
        for (class, o) in &ip.per_class {
            if let Some(g) = &o.ip_id
                && !ip.ip_id_generators.contains_key(g)
            {
                return Err(err(format!(
                    "class {class:?}: unknown IP ID generator {g:?}"
                )));
            }
        }
        let tcp = &self.tcp;
        if let IsnSpec::RandomIncrement {
            min,
            max,
            multiple_of,
        } = tcp.isn
            && (min > max || multiple_of == 0)
        {
            return Err(err("isn: need min <= max and multiple_of > 0".into()));
        }
        if tcp.timestamps.hz > 1_000_000 {
            return Err(err("timestamps.hz above 1 MHz".into()));
        }
        let sa = &tcp.syn_ack;
        if sa.window_scale > 14 {
            return Err(err("syn_ack.window_scale above 14".into()));
        }
        if sa.mss.value < 64 {
            return Err(err("syn_ack.mss.value below 64".into()));
        }
        if sa.ecn.setup_reply.0 & !(TcpFlags::ECE | TcpFlags::CWR) != 0 {
            return Err(err("syn_ack.ecn.setup_reply may only hold C and E".into()));
        }
        if sa
            .ecn
            .window_on_echo_percent
            .is_some_and(|p| !(1..=100).contains(&p))
        {
            return Err(err("syn_ack.ecn.window_on_echo_percent is 1..=100".into()));
        }
        if let WindowRule::Table { cases, .. } = &sa.window
            && cases.len() > 64
        {
            return Err(err("syn_ack.window: at most 64 cases".into()));
        }
        sa.options
            .check()
            .map_err(|p| err(format!("syn_ack.options: {p}")))?;
        check_quirks(&sa.quirks).map_err(|p| err(format!("syn_ack.quirks: {p}")))?;
        check_schedule(&sa.retransmit).map_err(|p| err(format!("syn_ack.retransmit: {p}")))?;
        check_schedule(&tcp.active_open.retransmit)
            .map_err(|p| err(format!("active_open.retransmit: {p}")))?;
        layout::check_slots(&tcp.active_open.options, tcp.active_open.padding)
            .map_err(|p| err(format!("active_open.options: {p}")))?;
        let v = &tcp.syn_validation;
        if v.max_window_scale > 14 || v.min_peer_mss == 0 || v.default_peer_mss == 0 {
            return Err(err("syn_validation bounds".into()));
        }
        if let MalformedPolicy::Reply(r) = &v.malformed_options {
            self.check_reply(r)
                .map_err(|p| err(format!("syn_validation: {p}")))?;
        }
        let open = [
            ("syn_fin", &tcp.open_port.syn_fin, true),
            ("syn_ack", &tcp.open_port.syn_ack, true),
            ("null", &tcp.open_port.null, false),
            ("ack", &tcp.open_port.ack, false),
            ("fin", &tcp.open_port.fin, false),
            ("xmas", &tcp.open_port.xmas, false),
            ("other", &tcp.open_port.other, false),
        ];
        for (name, reply, syn) in open {
            self.check_probe(reply, syn)
                .map_err(|p| err(format!("open_port.{name}: {p}")))?;
        }
        let closed = [
            ("syn", &tcp.closed_port.syn),
            ("syn_fin", &tcp.closed_port.syn_fin),
            ("syn_ack", &tcp.closed_port.syn_ack),
            ("null", &tcp.closed_port.null),
            ("ack", &tcp.closed_port.ack),
            ("fin", &tcp.closed_port.fin),
            ("xmas", &tcp.closed_port.xmas),
            ("other", &tcp.closed_port.other),
        ];
        for (name, reply) in closed {
            self.check_probe(reply, false)
                .map_err(|p| err(format!("closed_port.{name}: {p}")))?;
        }
        self.check_probe(&tcp.on_backlog_full, false)
            .map_err(|p| err(format!("on_backlog_full: {p}")))?;
        if tcp.backlog == 0 {
            return Err(err("backlog must be positive".into()));
        }
        let c = &tcp.connection;
        if c.rcv_buffer < 1 || c.rcv_buffer > MAX_BUFFER || c.snd_buffer < 1 {
            return Err(err("connection buffers must be 1..=16 MiB".into()));
        }
        if c.snd_buffer > MAX_BUFFER {
            return Err(err("connection.snd_buffer above 16 MiB".into()));
        }
        if c.window_growth
            .is_some_and(|g| g.capacity > MAX_BUFFER || g.ceiling > MAX_BUFFER)
        {
            return Err(err("connection.window_growth above 16 MiB".into()));
        }
        if c.probe_floor_ms > MAX_TIMER_MS {
            return Err(err("connection.probe_floor_ms too large".into()));
        }
        if c.invalid_ack_interval_ms > MAX_TIMER_MS {
            return Err(err("connection timer above one hour".into()));
        }
        if c.initial_cwnd_segments == 0 || c.ack_every_segments == 0 {
            return Err(err("connection: cwnd and ack_every must be positive".into()));
        }
        let r = c.rto;
        if r.min_ms == 0 || r.min_ms > r.max_ms || r.max_ms > MAX_TIMER_MS || r.initial_ms == 0 {
            return Err(err("connection.rto bounds".into()));
        }
        let timers = [
            c.delayed_ack_ms,
            c.time_wait_ms,
            c.fin_wait2_timeout_ms,
            r.initial_ms,
        ];
        if timers.iter().any(|t| *t > MAX_TIMER_MS) {
            return Err(err("connection timer above one hour".into()));
        }
        if let Some(k) = c.keepalive
            && (k.idle_ms == 0 || k.interval_ms == 0 || k.idle_ms > 86_400_000)
        {
            return Err(err(
                "keepalive timers must be positive and below one day".into()
            ));
        }
        c.segment_options
            .check()
            .map_err(|p| err(format!("connection.segment_options: {p}")))?;
        for rl in [self.icmp.echo.rate_limit, self.icmp.unreachable.rate_limit]
            .into_iter()
            .flatten()
        {
            if rl.burst == 0 {
                return Err(err("rate limit burst must be positive".into()));
            }
        }
        if let QuoteRule::UpTo { max_reply_len } = self.icmp.unreachable.quote
            && max_reply_len < 56
        {
            return Err(err("icmp.unreachable.quote.max_reply_len below 56".into()));
        }
        if let Some(f) = &self.ip.fragments {
            extended::check_fragments(f).map_err(|p| err(format!("ip.fragments: {p}")))?;
        }
        if let Some(c) = &tcp.syn_cookies {
            extended::check_cookies(c).map_err(|p| err(format!("tcp.syn_cookies: {p}")))?;
        }
        if let Some(v) = &self.ipv6 {
            extended::check_ipv6(v).map_err(|p| err(format!("ipv6: {p}")))?;
            if let (Some(c), Some(t)) = (&tcp.syn_cookies, &v.cookie_mss_table)
                && (1usize << c.mss_bits.min(4)) < t.len()
            {
                return Err(err(
                    "ipv6.cookie_mss_table has more entries than tcp.syn_cookies.mss_bits can index"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    fn check_probe(&self, reply: &ProbeReply, syn_class: bool) -> Result<(), String> {
        match reply {
            ProbeReply::Silent => Ok(()),
            ProbeReply::Handshake if syn_class => Ok(()),
            ProbeReply::Handshake => Err("handshake only applies to SYN classes".into()),
            ProbeReply::Reply(r) => self.check_reply(r),
        }
    }

    fn check_reply(&self, r: &TcpReply) -> Result<(), String> {
        layout::check_slots(&r.options, r.padding)?;
        check_quirks(&r.quirks)?;
        if r.data.0.len() > 1024 {
            return Err("reply data above 1024 bytes".into());
        }
        if let Some(g) = &r.ip.ip_id
            && !self.ip.ip_id_generators.contains_key(g)
        {
            return Err(format!("unknown IP ID generator {g:?}"));
        }
        Ok(())
    }
}

fn check_quirks(q: &ReplyQuirks) -> Result<(), String> {
    if q.x2 > 0x0f {
        return Err("x2 is a 4-bit field".into());
    }
    Ok(())
}

fn check_schedule(s: &RetransmitSchedule) -> Result<(), String> {
    if s.timeouts_ms.is_empty() || s.timeouts_ms.len() > MAX_SCHEDULE_LEN {
        return Err(format!("1..={MAX_SCHEDULE_LEN} entries required"));
    }
    if s.timeouts_ms.iter().any(|t| *t == 0 || *t > MAX_TIMER_MS) {
        return Err("each wait must be 1 ms..=1 h".into());
    }
    Ok(())
}
