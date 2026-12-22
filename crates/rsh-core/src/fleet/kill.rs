//! The signed kill list (FR-51, docs/07 §2.4): every kill switch engaged right now, as one
//! document that the control plane signs and farm nodes poll on their own short interval.
//!
//! It is separate from the [desired state](super::DesiredState) on purpose: a kill must reach
//! the nodes even when the desired state cannot be published because some part of the fleet is
//! invalid. An entry therefore names what to stop and nothing else, and a node applies it to
//! whatever it is serving.
//!
//! The list is complete: a switch that is no longer listed has been released. A verifier must
//! therefore never treat a missing or unreadable list as an empty one.

use serde::{Deserialize, Deserializer, Serialize};

use super::signing::{SignedDocument, SigningError, SigningKey, TrustedKeys, sign};
use crate::macros::closed_enum;
use crate::timestamp::Timestamp;

/// Kind of a signed [`KillList`].
pub const KILL_SWITCH_KIND: &str = "rshoney.kill-switches.v1";
/// Default upper bound on a signed kill-list payload, in bytes (8 MiB).
pub const DEFAULT_MAX_KILL_PAYLOAD: usize = 8 << 20;

closed_enum! {
    /// What a kill switch stops.
    pub enum KillScope {
        /// One session; the target is its id.
        Session => "session",
        /// One decoy; the target is its id.
        Decoy => "decoy",
        /// One sensor; the target is its id.
        Sensor => "sensor",
        /// Every sensor and decoy of a sensor group; the target is the group.
        SensorGroup => "sensor_group",
        /// Every twin; no target.
        TwinFarm => "twin_farm",
        /// Everything; no target.
        Global => "global",
        /// A scope of a newer control plane that this side does not know. A node cannot tell
        /// what it covers, so it stops everything.
        Unknown => "unknown",
    }
}

/// Reads a scope; one this side does not know is [`KillScope::Unknown`], not an error that
/// would refuse the whole list and every other switch in it.
fn scope<'de, D: Deserializer<'de>>(d: D) -> Result<KillScope, D::Error> {
    let s = String::deserialize(d)?;
    Ok(s.parse().unwrap_or(KillScope::Unknown))
}

/// One engaged switch, as a node needs it.
///
/// Unknown fields are ignored, so that a node keeps applying kills when the control plane
/// starts to say more about each switch.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KillEntry {
    /// The switch.
    pub id: String,
    /// Scope.
    #[serde(deserialize_with = "scope")]
    pub scope: KillScope,
    /// Session id, decoy id, sensor id or sensor group; absent for `twin_farm` and `global`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Every engaged switch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillList {
    /// Monotonic generation of the list.
    pub generation: u64,
    /// When it was signed; nodes report a list that is older than they accept.
    pub issued_at: Timestamp,
    /// The engaged switches. Required: a list without it is refused rather than read as empty.
    pub engaged: Vec<KillEntry>,
}

impl KillList {
    /// Signs this list.
    pub fn sign(&self, key: &SigningKey, key_id: &str) -> Result<SignedDocument, SigningError> {
        sign(self, KILL_SWITCH_KIND, key, key_id)
    }

    /// Verifies and parses a signed kill list of at most `max_payload` bytes.
    pub fn verify(
        doc: &SignedDocument,
        trusted: &TrustedKeys,
        max_payload: usize,
    ) -> Result<Self, SigningError> {
        doc.verify(KILL_SWITCH_KIND, trusted, max_payload)
    }
}
