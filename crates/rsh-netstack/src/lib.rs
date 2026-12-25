//! `rsh-netstack` — a userspace TCP/IP stack whose observable behaviour is a persona.
//!
//! Decoy addresses receive raw IP packets through the farm's layer-3 tunnel. This crate
//! answers them as the operating system the decoy claims to be: every field that active
//! operating-system detection and passive SYN-ACK analysis measure — initial TTL, DF, IP
//! identifier sequences, SYN-ACK window and option layout, timestamps, initial sequence
//! numbers, ECN, the replies (or silence) to unusual probes on open and closed ports, ICMP
//! echo and unreachable details, retransmission schedules — is read from a
//! [`persona::NetPersona`] rather than written in code (rule R1).
//!
//! Layers:
//!
//! * [`wire`] — lossless parsing and exact building of IPv4, TCP, UDP and ICMP.
//! * [`persona`] — the serde model of observable behaviour.
//! * [`surface`] — which ports of which decoy address are open, closed or filtered.
//! * [`stack`] — the sans-IO core: [`Stack::handle_packet`] and [`Stack::poll`] return
//!   [`Actions`] (packets, telemetry, application notifications, next timer).
//! * [`bridge`] — an async driver that owns a [`Stack`] and a [`bridge::PacketIo`] device and
//!   hands out [`bridge::TcpStream`]s implementing [`rsh_base::Io`].
//! * [`osprobe`] — the standard operating-system detection probe sequence and the
//!   computation of its test values, for tests and lab comparison.
//!
//! Telemetry ([`events::NetEvent`]) carries every client SYN verbatim and decoded for passive
//! client fingerprinting, every probe of a port without a connection, and anomalies.
#![forbid(unsafe_code)]

pub mod bridge;
pub mod events;
mod generators;
pub mod limits;
pub mod observe;
pub mod osprobe;
pub mod persona;
pub mod stack;
pub mod surface;
pub mod wire;

pub use events::{ClientSyn, ConnId, NetEvent};
pub use limits::{ExtendedLimits, StackLimits};
pub use persona::NetPersona;
pub use stack::{
    Accepted, Actions, AppEvent, ConnError, ConnStatus, Datagram, Stack, StackConfig, StackError,
    TcpState,
};
pub use surface::{HostConfig, PortState, Surface};
