//! Packet parsing and building.
//!
//! Hand-written rather than taken from a packet crate because the stack must emit fields
//! that general-purpose builders normalise away (reserved bits, odd option layouts, echoed
//! checksums in quoted datagrams) and must keep every received byte for fingerprinting.
//! Parsers borrow the input, never panic, and report malformed input as [`WireError`].

pub mod checksum;
pub mod icmp;
pub mod icmp6;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod udp;

use serde::{Deserialize, Serialize};

/// Why a packet could not be delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum WireError {
    /// The buffer ends before the header or the declared length.
    #[error("truncated packet")]
    Truncated,
    /// Unexpected IP version nibble.
    #[error("unsupported IP version {0}")]
    BadVersion(u8),
    /// Header length field smaller than the minimum or larger than the buffer.
    #[error("bad header length")]
    BadHeaderLength,
    /// IPv4 total length smaller than the header.
    #[error("bad total length")]
    BadTotalLength,
}
