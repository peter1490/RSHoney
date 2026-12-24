//! Persona sections added after the first release: fragment and segment reassembly policies,
//! SYN cookies, data carried by a SYN, urgent data, and the IPv6 behaviour of a host.
//!
//! Every field here is optional in persona documents and its absence keeps the behaviour the
//! stack had before the section existed (fragments dropped, first-wins segment reassembly, no
//! SYN cookies, SYN data discarded, urgent data inline, IPv6 not served).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{EchoSpec, HexBytes, OptionLayout, RateLimit, ReplyClass, TosRule, WindowRule};

/// Which bytes win where two fragments (IP) or two segments (TCP) cover the same range.
///
/// Written `first`, `last`, `discard`, `discard_partial` or `{rules: {…}}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    /// Bytes already held win.
    #[default]
    First,
    /// Bytes of the newer fragment or segment win.
    Last,
    /// An overlapping arrival is discarded (IP: the whole datagram is dropped; TCP: the new
    /// segment is dropped).
    Discard,
    /// An arrival lying entirely within one run of bytes held is ignored; any other overlap
    /// is treated as under [`OverlapPolicy::Discard`]. A run grows only by appending at the
    /// highest offset held, so pieces that arrived out of order stay separate runs. This is
    /// the IP reassembly of Linux, verified by the `linux_stack` test.
    DiscardPartial,
    /// Decided per overlap from where the new piece starts and ends relative to the piece it
    /// overlaps (as that piece originally arrived).
    Rules(OverlapRules),
}

/// The decision table of [`OverlapPolicy::Rules`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlapRules {
    /// The new piece starts before the old one.
    pub new_starts_before: OverlapWinner,
    /// Both start at the same offset and the new piece ends after the old one.
    pub same_start_new_longer: OverlapWinner,
    /// Both start at the same offset and the new piece ends at or before the old one.
    pub same_start_new_not_longer: OverlapWinner,
    /// The new piece starts after the old one.
    pub new_starts_after: OverlapWinner,
}

/// Which side of an overlap is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlapWinner {
    /// The bytes already held.
    Old,
    /// The new bytes.
    New,
}

impl OverlapPolicy {
    /// Winner of an overlap between a new piece `[new.0, new.1)` and an old piece that arrived
    /// as `[old.0, old.1)`. The discarding policies report `Old` (callers handle them before
    /// asking).
    pub fn winner(&self, new: (u64, u64), old: (u64, u64)) -> OverlapWinner {
        match self {
            OverlapPolicy::First | OverlapPolicy::Discard | OverlapPolicy::DiscardPartial => {
                OverlapWinner::Old
            }
            OverlapPolicy::Last => OverlapWinner::New,
            OverlapPolicy::Rules(r) => {
                if new.0 < old.0 {
                    r.new_starts_before
                } else if new.0 == old.0 {
                    if new.1 > old.1 {
                        r.same_start_new_longer
                    } else {
                        r.same_start_new_not_longer
                    }
                } else {
                    r.new_starts_after
                }
            }
        }
    }

    /// True when adjacent pieces may be merged (the decision never depends on how pieces
    /// originally arrived).
    pub(crate) fn origin_free(&self) -> bool {
        matches!(self, OverlapPolicy::First | OverlapPolicy::Last)
    }

    /// True when some overlapping arrivals are thrown away instead of trimmed.
    pub(crate) fn discards(&self) -> bool {
        matches!(self, OverlapPolicy::Discard | OverlapPolicy::DiscardPartial)
    }
}

/// Reassembly of fragmented datagrams (IPv4 `ip.fragments`, IPv6 `ipv6.fragments`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentSpec {
    /// Time a datagram has to be completed, counted from its first fragment, in milliseconds.
    pub timeout_ms: u32,
    /// What wins when fragments overlap.
    pub overlap: OverlapPolicy,
    /// On timeout, send ICMP time exceeded (fragment reassembly) when the first fragment had
    /// arrived.
    pub time_exceeded: bool,
    /// A fragment other than the last whose payload is shorter than this drops its datagram
    /// (0 accepts any length).
    #[serde(default)]
    pub min_fragment_payload: u16,
    /// A fragment other than the last whose payload length is no multiple of 8 is cut to one
    /// (IPv4 Linux); otherwise it is dropped.
    #[serde(default)]
    pub trim_unaligned: bool,
    /// A fragment with no data, or none left after `trim_unaligned`, drops its datagram
    /// (Linux). Off: it is ignored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub empty_discards: bool,
    /// The ECN bits of the fragments are combined (RFC 3168 §5.3): a datagram that mixes
    /// not-ECN-capable fragments with others is dropped, and one with a "congestion
    /// experienced" fragment carries that mark.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub combine_ecn: bool,
}

/// Learning the path MTU to a peer from ICMP "fragmentation needed" (IPv4, RFC 1191). Later
/// datagrams to that peer are kept within it: TCP sends smaller segments, the rest leaves as
/// fragments. A report is believed when the packet it quotes can be one the host sent: an
/// echo reply, a UDP datagram, or a TCP segment in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMtuSpec {
    /// A report below this (at least 68) is taken as this.
    pub min_mtu: u16,
    /// How long a report is remembered, in milliseconds.
    pub lifetime_ms: u32,
    /// After a report below `min_mtu`, packets to that peer lose the don't-fragment bit.
    pub clear_df_below_min: bool,
    /// Believe a quoted UDP datagram whatever its source port; otherwise only an open one.
    pub udp_any_port: bool,
    /// A TCP quote of the sequence number that would be sent next also counts, not only one
    /// of data in flight.
    #[serde(default)]
    pub quote_next_byte: bool,
    /// The same report arriving in the second half of an entry's life starts the life again.
    #[serde(default)]
    pub renew_after_half: bool,
    /// New connections to a peer with a learned path MTU advertise the MSS that fits it
    /// (Linux), not the link's.
    #[serde(default)]
    pub advertise_learned: bool,
    /// SYN-ACKs keep the don't-fragment bit after a report below `min_mtu`, although
    /// `clear_df_below_min` clears it on everything else (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_df_on_syn_ack: bool,
}

/// Treatment of data carried by a SYN to an open port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynDataPolicy {
    /// Ignored: the SYN-ACK acknowledges the SYN only and the peer must send the data again.
    #[default]
    Discard,
    /// Held: the SYN-ACK acknowledges the SYN only; the data is delivered and acknowledged
    /// once the handshake completes.
    Queue,
    /// Accepted: the SYN-ACK acknowledges the data too, and it is delivered once the
    /// handshake completes.
    Accept,
}

/// When SYN cookies are used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieWhen {
    /// Only when the listener's backlog or a half-open limit is full.
    Overflow,
    /// For every SYN to an open port.
    Always,
}

/// New data on a connection whose application has closed it and whose peer has not sent its
/// FIN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataAfterClose {
    /// Acknowledged; nothing reads it.
    #[default]
    Ack,
    /// The connection is reset (RFC 1122 §4.2.2.13): the reply is the `open_port.ack` one.
    Reset,
}

/// Lowest acknowledgment number a synchronised connection accepts. A segment below it is
/// dropped and answered with a challenge ACK.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OldAckLimit {
    /// No limit: an old acknowledgment is ignored and the data of its segment taken.
    #[default]
    None,
    /// The largest window the peer has offered below the oldest unacknowledged byte
    /// (RFC 5961 §5.2).
    MaxWindow,
    /// As `max_window`, the window also no larger than what the peer has acknowledged so far.
    MaxWindowAcked,
}

/// Replies of a half-open connection. Everything off is the engine's long-standing behaviour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HalfOpenSpec {
    /// A segment with a good acknowledgment number or none that is outside the window (an
    /// old SYN+ACK, say) or fails PAWS is answered with an ACK (off: a reset when it carries
    /// an acknowledgment, silence otherwise).
    #[serde(default)]
    pub ack_unacceptable: bool,
    /// A SYN inside the window ends the half-open connection with a reset answering the
    /// segment (`open_port.ack` when it carries an acknowledgment, else `closed_port.syn`).
    /// Off: as on a synchronised connection, `challenge_ack` deciding.
    #[serde(default)]
    pub reset_on_syn: bool,
    /// With `challenge_ack`, an RST inside the window that is not exact is answered with a
    /// challenge ACK (off: silence).
    #[serde(default)]
    pub challenge_rst: bool,
    /// Any RST inside the window removes the half-open connection (Linux).
    #[serde(default)]
    pub reset_on_rst: bool,
    /// The acknowledgment that would complete the handshake is refused, and answered with an
    /// ACK, when it echoes a timestamp the SYN-ACK did not carry (Linux). A zero echo is
    /// accepted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub check_tsecr: bool,
    /// Segments are judged in the order of a listener (Linux). First the acknowledgment
    /// number: one that does not complete the handshake gets `open_port.ack`'s reset,
    /// nothing if the segment is a reset itself, and the connection stays. Then the
    /// timestamps and the window, for any flags: a segment that fails one is answered as
    /// unacceptable (with `check_tsecr`, a foreign echo fails too) and a reset is dropped.
    /// Only then do the reset and SYN rules apply.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ack_number_first: bool,
    /// Acknowledgments of a half-open connection carry the DSCP of the segment they answer,
    /// without its ECN bits (Linux).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ack_echoes_dscp: bool,
}

/// Stateless SYN-ACKs whose initial sequence number encodes the handshake (SYN cookies).
///
/// The sequence number is laid out, from the most significant bit: `counter_bits` bits of a
/// counter advancing every `period_ms`, `mss_bits` bits of an index into `mss_table`, and a
/// keyed hash of the connection, the counter and the peer's initial sequence number in the
/// remaining bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynCookieSpec {
    /// When cookies replace half-open state.
    pub when: CookieWhen,
    /// MSS values a cookie can encode, ascending. The peer's MSS is rounded down to the largest
    /// entry not above it (the first entry when all are above).
    pub mss_table: Vec<u16>,
    /// Bits of the counter (1..=8).
    pub counter_bits: u8,
    /// Bits of the MSS index (0..=4; the table must fit).
    pub mss_bits: u8,
    /// Counter period in milliseconds.
    pub period_ms: u32,
    /// Counter values accepted: the current one and `valid_periods - 1` before it.
    pub valid_periods: u8,
    /// Option layout of cookie SYN-ACKs; the SYN-ACK layout when absent.
    #[serde(default)]
    pub syn_ack_options: Option<OptionLayout>,
    /// Carry the peer's window scale, SACK-permitted and ECN request in the six low bits of
    /// the SYN-ACK's TSval (when it carries a timestamp), so that the final ACK's TSecr
    /// restores them. Without it a cookie connection negotiates none of them.
    #[serde(default)]
    pub options_in_timestamp: bool,
    /// The receive window of a connection rebuilt from a cookie, evaluated with the peer's
    /// MSS from the cookie and without the deduction for timestamps (Linux chooses it again
    /// when the final ACK arrives). Absent: the SYN-ACK's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub established_window: Option<WindowRule>,
}

/// Where an emitted urgent pointer points, and what a received one designates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrgentPointer {
    /// At the byte following the urgent byte (sequence of the segment plus pointer is one past
    /// the urgent data).
    #[default]
    AfterLast,
    /// At the last urgent byte (RFC 1122 §4.2.2.4 reading).
    AtLast,
}

/// Urgent data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrgentSpec {
    /// Pointer convention.
    #[serde(default)]
    pub pointer: UrgentPointer,
    /// The received urgent byte is taken out of the stream and kept apart (read with
    /// `Stack::recv_urgent`) instead of staying inline.
    #[serde(default)]
    pub out_of_band: bool,
    /// Under `after_last`, a received pointer of zero designates the first byte of the segment
    /// (Linux); otherwise it designates nothing.
    #[serde(default)]
    pub zero_is_first: bool,
    /// A read returns no further than the place the out-of-band byte was taken from; the next
    /// one carries on (Linux).
    #[serde(default)]
    pub read_stops_at_mark: bool,
}

// ---------------------------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------------------------

/// Flow label of an emitted IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowLabelRule {
    /// Zero.
    Zero,
    /// Copied from the packet being answered (zero when there is none).
    Echo,
    /// A keyed hash of the addresses, protocol and ports: constant per flow.
    PerFlow,
    /// Linux's automatic labels. A connection has one of its own, drawn when it is created
    /// and again at each repetition of its SYN-ACK and each retransmission timeout. Other
    /// packets carry a keyed hash of the addresses, the protocol and the ports, or, for
    /// ICMPv6, the type and code.
    PerConnection,
    /// Random per packet.
    Random,
}

/// Per-class override of IPv6 header fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Override {
    /// Hop limit.
    #[serde(default)]
    pub hop_limit: Option<u8>,
    /// Traffic class.
    #[serde(default)]
    pub traffic_class: Option<TosRule>,
    /// Flow label.
    #[serde(default)]
    pub flow_label: Option<FlowLabelRule>,
}

/// ICMPv6 error messages (destination unreachable, time exceeded, parameter problem).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Icmp6ErrorSpec {
    /// Total length of an error packet (IPv6 header included) the quote is cut to fit
    /// (96..=1280).
    pub max_reply_len: u16,
    /// The four bytes after the checksum of unreachable and time-exceeded messages.
    #[serde(default)]
    pub unused: u32,
    /// Rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
}

/// Answers to neighbour solicitations for the host's address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborSpec {
    /// Router flag of advertisements.
    pub router: bool,
    /// Override flag of advertisements.
    pub override_flag: bool,
    /// Link-layer address carried in a target link-layer address option (none when absent).
    #[serde(default)]
    pub link_address: Option<HexBytes>,
    /// Answer duplicate address detection probes (solicitations from the unspecified
    /// address).
    #[serde(default)]
    pub answer_dad: bool,
    /// A unicast solicitation is answered without the override flag and without the
    /// link-layer address option (Linux).
    #[serde(default)]
    pub bare_unicast_reply: bool,
}

/// IPv6 behaviour of a host. Hosts with an IPv6 address require it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Behaviour {
    /// Hop limit of emitted packets.
    pub hop_limit: u8,
    /// Traffic class of emitted packets.
    pub traffic_class: TosRule,
    /// Flow label of emitted packets.
    pub flow_label: FlowLabelRule,
    /// Per-class overrides.
    #[serde(default)]
    pub per_class: BTreeMap<ReplyClass, Ipv6Override>,
    /// MSS of SYN-ACKs and active opens over IPv6 (`tcp.syn_ack.mss.value` when absent).
    #[serde(default)]
    pub mss: Option<u16>,
    /// MSS assumed over IPv6 for a peer that names none
    /// (`tcp.syn_validation.default_peer_mss` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_peer_mss: Option<u16>,
    /// MSS values a SYN cookie encodes over IPv6 (`tcp.syn_cookies.mss_table` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_mss_table: Option<Vec<u16>>,
    /// Echo replies.
    pub echo: EchoSpec,
    /// Error messages.
    pub errors: Icmp6ErrorSpec,
    /// Answer packets whose next header is not handled with a parameter problem (code 1).
    pub unknown_next_header: bool,
    /// Next headers that are taken without a word, however `unknown_next_header` says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub silent_next_headers: Vec<u8>,
    /// Extension headers the system does not process: each counts as the upper layer (51:
    /// a system with no AH treats it as an unknown protocol).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unprocessed_headers: Vec<u8>,
    /// With segments left in a routing header: the types that are dropped in silence, any
    /// other being reported as an erroneous header field. Absent: every one is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_routing_types: Option<Vec<u8>>,
    /// Neighbour discovery; solicitations are reported and not answered when absent.
    #[serde(default)]
    pub neighbor: Option<NeighborSpec>,
    /// Fragment reassembly; fragments are dropped (with an anomaly) when absent.
    #[serde(default)]
    pub fragments: Option<FragmentSpec>,
    /// Lower a connection's send MSS on a Packet Too Big quoting data it has in flight, and
    /// resend (RFC 8201). Ignored when false (the default).
    #[serde(default)]
    pub path_mtu_discovery: bool,
    /// MTU of the link, at least 1280: a longer datagram leaves as fragments, and TCP
    /// segments are kept within it. Absent: nothing is split.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Remember a Packet Too Big per peer (RFC 8201), for everything sent to it, when it
    /// quotes a packet the host can have sent. Takes the place of `path_mtu_discovery`.
    /// `min_mtu` is at least 1280; `clear_df_below_min` has no meaning in IPv6.
    #[serde(default)]
    pub path_mtu: Option<PathMtuSpec>,
    /// A first fragment too short to hold the upper-layer header gets a parameter problem,
    /// code 3 (RFC 7112).
    #[serde(default)]
    pub header_chain_errors: bool,
    /// Processing of Hop-by-Hop and Destination Options; their contents are not looked at
    /// when absent.
    #[serde(default)]
    pub options: Option<Ipv6OptionSpec>,
    /// Answer a fragment that can never be reassembled with a parameter problem, code 0
    /// (RFC 8200 §4.5): a length that is no multiple of 8 on a fragment with more to follow,
    /// or data past byte 65,535. Ignored silently when false (the default).
    #[serde(default)]
    pub fragment_errors: bool,
}

/// Which IPv6 options the host knows. Any other one is treated as the two high bits of its
/// type ask (RFC 8200 §4.2): skipped, discarded silently, or discarded with a parameter
/// problem. A Hop-by-Hop header that is not first is answered like an unknown next header.
/// Router advertisements and redirects are never acted on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6OptionSpec {
    /// Option types accepted besides Pad1 and PadN.
    #[serde(default)]
    pub recognised: Vec<u8>,
    /// A header with more than this many bytes of padding in a row is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_padding: Option<u8>,
    /// A header whose PadN holds anything but zeroes is dropped.
    #[serde(default)]
    pub zero_padding: bool,
    /// A header with more than this many options other than padding is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_options: Option<u8>,
    /// A Jumbo Payload option (RFC 2675) in a Hop-by-Hop header that says 65,535 or less is
    /// reported as an erroneous header field, pointing at its value.
    #[serde(default)]
    pub report_small_jumbo: bool,
}

pub(crate) fn check_fragments(f: &FragmentSpec) -> Result<(), String> {
    if f.timeout_ms == 0 || f.timeout_ms > super::MAX_TIMER_MS {
        return Err("timeout_ms must be 1 ms..=1 h".into());
    }
    Ok(())
}

/// An MSS table a cookie can encode: 1 to 16 values of at least 64, strictly ascending.
fn check_mss_table(name: &str, table: &[u16]) -> Result<(), String> {
    if table.is_empty() || table.len() > 16 {
        return Err(format!("{name} needs 1..=16 entries"));
    }
    if table.windows(2).any(|w| w[0] >= w[1]) {
        return Err(format!("{name} must be strictly ascending"));
    }
    if table.iter().any(|m| *m < 64) {
        return Err(format!("{name} entries must be at least 64"));
    }
    Ok(())
}

pub(crate) fn check_cookies(c: &SynCookieSpec) -> Result<(), String> {
    check_mss_table("mss_table", &c.mss_table)?;
    if c.counter_bits == 0 || c.counter_bits > 8 {
        return Err("counter_bits must be 1..=8".into());
    }
    if c.mss_bits > 4 || (1usize << c.mss_bits) < c.mss_table.len() {
        return Err("mss_bits must be 0..=4 and index every mss_table entry".into());
    }
    if c.period_ms == 0 || c.period_ms > super::MAX_TIMER_MS {
        return Err("period_ms must be 1 ms..=1 h".into());
    }
    if c.valid_periods == 0 || u32::from(c.valid_periods) > (1u32 << c.counter_bits) / 2 {
        return Err("valid_periods must be 1..=2^(counter_bits-1)".into());
    }
    if let Some(l) = &c.syn_ack_options {
        l.check()?;
    }
    Ok(())
}

pub(crate) fn check_ipv6(v: &Ipv6Behaviour) -> Result<(), String> {
    if v.hop_limit == 0 {
        return Err("hop_limit must be positive".into());
    }
    if v.per_class.values().any(|o| o.hop_limit == Some(0)) {
        return Err("per_class hop_limit must be positive".into());
    }
    if let Some(m) = v.mss
        && m < 64
    {
        return Err("mss below 64".into());
    }
    if v.default_peer_mss == Some(0) {
        return Err("default_peer_mss must be positive".into());
    }
    if let Some(t) = &v.cookie_mss_table {
        check_mss_table("cookie_mss_table", t)?;
    }
    if v.errors.max_reply_len < 96 || v.errors.max_reply_len > 1280 {
        return Err("errors.max_reply_len must be 96..=1280".into());
    }
    for rl in [v.echo.rate_limit, v.errors.rate_limit]
        .into_iter()
        .flatten()
    {
        if rl.burst == 0 {
            return Err("rate limit burst must be positive".into());
        }
    }
    if let Some(n) = &v.neighbor
        && let Some(l) = &n.link_address
        && (l.0.is_empty() || l.0.len() > 14)
    {
        return Err("neighbor.link_address must be 1..=14 bytes".into());
    }
    if let Some(f) = &v.fragments {
        check_fragments(f).map_err(|p| format!("fragments: {p}"))?;
    }
    if v.mtu.is_some_and(|m| m < 1280) || v.path_mtu.is_some_and(|p| p.min_mtu < 1280) {
        return Err("an IPv6 MTU is at least 1280".into());
    }
    Ok(())
}
