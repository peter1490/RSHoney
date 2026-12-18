//! Persona sections added after the first release: fragment and segment reassembly policies,
//! SYN cookies, data carried by a SYN, urgent data, and the IPv6 behaviour of a host.
//!
//! Every field here is optional in persona documents and its absence keeps the behaviour the
//! stack had before the section existed (fragments dropped, first-wins segment reassembly, no
//! SYN cookies, SYN data discarded, urgent data inline, IPv6 not served).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{EchoSpec, HexBytes, OptionLayout, RateLimit, ReplyClass, TosRule};

/// Which bytes win where two fragments (IP) or two segments (TCP) cover the same range.
///
/// Written `first`, `last`, `discard` or `{rules: {…}}`.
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
    /// as `[old.0, old.1)`. `Discard` reports `Old` (callers handle it before asking).
    pub fn winner(&self, new: (u64, u64), old: (u64, u64)) -> OverlapWinner {
        match self {
            OverlapPolicy::First | OverlapPolicy::Discard => OverlapWinner::Old,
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
    /// Echo replies.
    pub echo: EchoSpec,
    /// Error messages.
    pub errors: Icmp6ErrorSpec,
    /// Answer packets whose next header is not handled with a parameter problem (code 1).
    pub unknown_next_header: bool,
    /// Neighbour discovery; solicitations are reported and not answered when absent.
    #[serde(default)]
    pub neighbor: Option<NeighborSpec>,
    /// Fragment reassembly; fragments are dropped (with an anomaly) when absent.
    #[serde(default)]
    pub fragments: Option<FragmentSpec>,
}

pub(crate) fn check_fragments(f: &FragmentSpec) -> Result<(), String> {
    if f.timeout_ms == 0 || f.timeout_ms > super::MAX_TIMER_MS {
        return Err("timeout_ms must be 1 ms..=1 h".into());
    }
    Ok(())
}

pub(crate) fn check_cookies(c: &SynCookieSpec) -> Result<(), String> {
    if c.mss_table.is_empty() || c.mss_table.len() > 16 {
        return Err("mss_table needs 1..=16 entries".into());
    }
    if c.mss_table.windows(2).any(|w| w[0] >= w[1]) {
        return Err("mss_table must be strictly ascending".into());
    }
    if c.mss_table.iter().any(|m| *m < 64) {
        return Err("mss_table entries must be at least 64".into());
    }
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
    Ok(())
}
