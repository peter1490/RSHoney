//! Telemetry emitted by the stack: raw material for passive client fingerprinting, scan
//! detection and anomaly reporting. Every type is serde-serialisable.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::persona::{HexBytes, ProbeClass};
use crate::surface::PortState;
use crate::wire::WireError;
use crate::wire::tcp::{RawOption, TcpFlags};

/// Identifier of a connection inside one stack. Never reused.
pub type ConnId = u64;

/// One telemetry event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NetEvent {
    /// A SYN arrived (any port state): everything passive client fingerprinting needs.
    ClientSyn(Box<ClientSyn>),
    /// A TCP segment that matched no connection and was not a SYN to an open port.
    TcpProbe(TcpProbeSeen),
    /// A UDP datagram arrived.
    Udp(UdpSeen),
    /// An ICMP message arrived.
    Icmp(IcmpSeen),
    /// A connection reached ESTABLISHED.
    Established(ConnSummary),
    /// A connection was released.
    Closed(ClosedSummary),
    /// Something malformed or unusual.
    Anomaly(Anomaly),
    /// A resource limit was reached.
    Limit(LimitReached),
    /// Events were dropped because a call produced more than the configured maximum.
    EventsDropped {
        /// Number dropped.
        count: u64,
    },
}

/// IP-level fields of a received packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpSeen {
    /// IP version.
    pub version: u8,
    /// TTL / hop limit.
    pub ttl: u8,
    /// TOS / traffic class.
    pub tos: u8,
    /// DF bit.
    pub df: bool,
    /// IP identifier (0 for IPv6).
    pub id: u16,
    /// Total length.
    pub total_length: u16,
    /// IP options (IPv4) or extension headers (IPv6), verbatim.
    pub options: HexBytes,
    /// Flow label (IPv6; 0 for IPv4).
    #[serde(default)]
    pub flow_label: u32,
}

/// A received SYN, decoded and verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSyn {
    /// Sender.
    pub peer: SocketAddr,
    /// Decoy address and port.
    pub local: SocketAddr,
    /// State of the port the SYN hit.
    pub port_state: PortState,
    /// IP-level fields.
    pub ip: IpSeen,
    /// Window field.
    pub window: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number (non-zero in a SYN is a quirk).
    pub ack: u32,
    /// Flags.
    pub flags: TcpFlags,
    /// Reserved/NS nibble.
    pub x2: u8,
    /// Urgent pointer.
    pub urgent: u16,
    /// Options in order, lossless.
    pub options: Vec<RawOption>,
    /// Compact option layout (`M,N,W,N,N,T,S`…).
    pub layout: String,
    /// MSS offered.
    pub mss: Option<u16>,
    /// Window scale offered.
    pub window_scale: Option<u8>,
    /// SACK permitted offered.
    pub sack_permitted: bool,
    /// TSval and TSecr.
    pub timestamp: Option<(u32, u32)>,
    /// Options area malformed.
    pub options_malformed: bool,
    /// Non-zero bytes after EOL.
    pub data_after_eol: bool,
    /// ECE and CWR both set.
    pub ecn_setup: bool,
    /// Payload length carried by the SYN.
    pub payload_len: usize,
    /// IP and TCP headers verbatim.
    pub headers: HexBytes,
}

/// A segment without a connection, other than a SYN to an open port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpProbeSeen {
    /// Sender.
    pub peer: SocketAddr,
    /// Decoy address and port.
    pub local: SocketAddr,
    /// Classification.
    pub class: ProbeClass,
    /// Flags as received.
    pub flags: TcpFlags,
    /// Port state.
    pub port_state: PortState,
    /// Whether the stack replied.
    pub replied: bool,
    /// IP-level fields.
    pub ip: IpSeen,
}

/// A received UDP datagram.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpSeen {
    /// Sender.
    pub peer: SocketAddr,
    /// Decoy address and port.
    pub local: SocketAddr,
    /// Port state.
    pub port_state: PortState,
    /// Payload length.
    pub payload_len: usize,
    /// Whether an ICMP error was sent.
    pub replied: bool,
}

/// A received ICMP message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpSeen {
    /// Sender.
    pub peer: IpAddr,
    /// Decoy address.
    pub local: IpAddr,
    /// ICMP type.
    pub kind: u8,
    /// ICMP code.
    pub code: u8,
    /// Identifier (echo, timestamp, mask).
    pub ident: u16,
    /// Sequence (echo, timestamp, mask).
    pub sequence: u16,
    /// Data length after the 8-byte header.
    pub payload_len: usize,
    /// Whether the stack replied.
    pub replied: bool,
    /// IP-level fields.
    pub ip: IpSeen,
}

/// A connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnSummary {
    /// Connection identifier.
    pub conn: ConnId,
    /// Remote end.
    pub peer: SocketAddr,
    /// Local end.
    pub local: SocketAddr,
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// Orderly close in both directions.
    Normal,
    /// The peer sent a reset.
    ResetByPeer,
    /// The application aborted, or closed with unread data.
    Aborted,
    /// Retransmissions exhausted.
    Timeout,
    /// Keep-alive probes unanswered.
    KeepaliveTimeout,
    /// The handshake never completed.
    HandshakeTimeout,
    /// Recycled to make room (limits).
    Evicted,
}

/// A released connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedSummary {
    /// Connection identifier.
    pub conn: ConnId,
    /// Remote end.
    pub peer: SocketAddr,
    /// Local end.
    pub local: SocketAddr,
    /// Why.
    pub reason: CloseReason,
    /// Payload bytes received.
    pub bytes_in: u64,
    /// Payload bytes sent (acknowledged or not).
    pub bytes_out: u64,
}

/// Kinds of anomaly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Could not be delimited.
    Malformed(WireError),
    /// IPv4 header checksum wrong (packet dropped).
    BadIpChecksum,
    /// TCP checksum wrong (dropped).
    BadTcpChecksum,
    /// UDP checksum wrong (dropped).
    BadUdpChecksum,
    /// TCP options the persona drops unanswered (`tcp.option_filter`): an authentication
    /// option with no key, or a length that cannot be followed.
    TcpOptionsRefused,
    /// ICMP checksum wrong (dropped).
    BadIcmpChecksum,
    /// A fragment: reassembled when the persona's `fragments` section says so, else dropped.
    Fragment,
    /// A fragment overlapped data already held for its datagram.
    FragmentOverlap,
    /// Overlapping fragment bytes differed (an evasion signature).
    FragmentConflict,
    /// A datagram was not completed in time.
    FragmentTimeout,
    /// A fragment was inconsistent (bad length, beyond the maximum datagram size,
    /// contradicting end, too short) and its datagram was dropped.
    FragmentInvalid,
    /// Out-of-order TCP data overlapped held data with different bytes.
    SegmentConflict,
    /// A segment carried urgent data.
    UrgentData,
    /// A SYN carried data.
    SynData,
    /// IPv6 extension headers present.
    Ipv6Extensions,
    /// An IPv6 option, or the place of a Hop-by-Hop header, made the host drop the packet.
    Ipv6OptionRefused,
    /// IPv6 routing header with segments left (not for this host; dropped).
    Ipv6Routing,
    /// A neighbour solicitation that does not follow RFC 4861 (dropped).
    BadNeighborSolicitation,
    /// IPv4 options present.
    IpOptions,
    /// Reserved IPv4 flag set.
    IpReservedFlag,
    /// IPv6 is not served yet.
    Ipv6Unsupported,
    /// Destination is not a configured decoy address.
    UnknownDestination,
    /// Source is unspecified, multicast, broadcast, loopback or the decoy itself.
    MartianSource,
    /// IP protocol not handled.
    UnknownProtocol(u8),
    /// TCP options malformed.
    MalformedTcpOptions,
    /// TCP reserved bits set.
    TcpReservedBits,
    /// UDP length field inconsistent.
    UdpLengthMismatch,
    /// Bytes after the IP total length.
    TrailingBytes,
    /// Segment outside the receive window or otherwise unacceptable on a connection.
    OutOfWindow,
}

/// Something malformed or unusual.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    /// Sender, when known.
    pub peer: Option<IpAddr>,
    /// Destination, when known.
    pub local: Option<IpAddr>,
    /// What.
    pub kind: AnomalyKind,
}

/// Which limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    /// Global connections.
    Connections,
    /// Connections per source.
    ConnectionsPerSource,
    /// Global half-open.
    HalfOpen,
    /// Half-open per source.
    HalfOpenPerSource,
    /// Listener backlog.
    Backlog,
    /// Buffered bytes.
    BufferedBytes,
    /// Reassembly queue.
    Reassembly,
    /// ICMP rate limit.
    IcmpRate,
    /// TIME-WAIT table.
    TimeWait,
    /// Packets per call.
    Transmit,
}

/// A limit was reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitReached {
    /// Which.
    pub kind: LimitKind,
    /// Source concerned, when there is one.
    pub peer: Option<IpAddr>,
}
