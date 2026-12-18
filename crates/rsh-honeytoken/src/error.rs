//! Library error type.

use crate::envelope::Tier;
use crate::keys::KeyId;

/// Everything that can go wrong while building a minter, minting or exporting.
///
/// Scanning never fails: hostile input only ever yields "no token here".
#[derive(Debug, thiserror::Error)]
pub enum HoneytokenError {
    /// Key material is malformed (wrong length, duplicate id, too many keys…).
    #[error("invalid key material: {0}")]
    Key(String),
    /// No key is currently allowed to mint new placements.
    #[error("no active key may mint new placements at this time")]
    NoActiveKey,
    /// The placement is pinned to a key that is unknown, revoked or past its verification window.
    #[error("key {0:?} is unknown, revoked or expired")]
    KeyUnavailable(KeyId),
    /// The requested token kind is not registered.
    #[error("unknown token kind `{0}`")]
    UnknownKind(String),
    /// A kind descriptor or format specification is invalid.
    #[error("invalid descriptor: {0}")]
    Descriptor(String),
    /// A carrier's format cannot hold any envelope tier.
    #[error(
        "carrier `{carrier}` holds {bits} bits, below the smallest tier the configuration allows ({min} bits)"
    )]
    InsufficientCapacity {
        /// `kind/role` of the carrier.
        carrier: String,
        /// Usable capacity of the format, in bits.
        bits: u32,
        /// Smallest capacity accepted.
        min: u32,
    },
    /// The placement id does not fit the placement field of the carrier's tier.
    #[error(
        "placement id {id} does not fit the {bits}-bit placement field of tier {tier:?} (carrier `{carrier}`)"
    )]
    PlacementOutOfRange {
        /// `kind/role` of the carrier.
        carrier: String,
        /// The placement id.
        id: u32,
        /// Width of the placement field.
        bits: u32,
        /// Tier selected for the carrier.
        tier: Tier,
    },
    /// A discriminator was requested but no carrier of the kind has room for one.
    #[error("kind `{0}` has no carrier with room for a discriminator")]
    DiscriminatorNotEncodable(String),
    /// A token could not be assembled (hash computation, encoding…).
    #[error("cannot assemble token of kind `{kind}`: {reason}")]
    Assemble {
        /// The kind id.
        kind: String,
        /// Why.
        reason: String,
    },
    /// The registry store failed (I/O, corrupt journal, limit reached).
    #[error("registry storage: {0}")]
    Storage(String),
    /// Invariant violation inside the library. Should not happen; report it.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Shorthand result type.
pub type Result<T, E = HoneytokenError> = std::result::Result<T, E>;
