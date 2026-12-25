//! The Kerberos service descriptor (catalogue kind `kerberos`, named after the surface's
//! profile).
//!
//! It names the KDC persona (kind `kerberos-persona`) and the principal directory (kind
//! `kerberos-directory`), and the per-decoy facts their `{{name}}` placeholders take. Bait
//! principals take their passwords from the decoy persona's honey accounts
//! (`password_from_auth_policy`); a password written in the directory is refused, so that the
//! only secrets are the persona's and the ticket-granting keys the node generates and keeps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::shared::facts::{BasisName, FactSource};
use crate::shared::pump::BridgeLimits;
use crate::shared::window::AggregationSettings;

/// Catalogue kind of the service descriptor.
pub const KIND: &str = "kerberos";
/// Catalogue kind of KDC personas.
pub const PERSONA_KIND: &str = "kerberos-persona";
/// Catalogue kind of principal directories.
pub const DIRECTORY_KIND: &str = "kerberos-directory";

fn default_delay_cap() -> u64 {
    2_000
}

/// `kerberos` descriptor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KerberosDescriptor {
    /// KDC persona (`kerberos-persona/<name>`): realm, encodings, error table, limits, pacing.
    pub persona: String,
    /// Principal directory (`kerberos-directory/<name>`): principals, SPNs, bait.
    pub directory: String,
    /// Principals taken from the persona's world, added to `directory` (whose own names and
    /// SPNs win).
    #[serde(default)]
    pub world: Option<crate::catalog::world::principals::WorldPrincipals>,
    /// Values of the `{{name}}` placeholders of the persona and the directory, per decoy.
    #[serde(default)]
    pub facts: BTreeMap<String, FactSource>,
    /// How realms map to the decoy persona's account domains.
    #[serde(default)]
    pub accounts: RealmAccounts,
    /// What the documents were made from (`rshoney.response.basis`).
    #[serde(default)]
    pub basis: BasisName,
    /// Engine-to-bus bridge.
    #[serde(default)]
    pub bridge: BridgeLimits,
    /// Node-side settings (not visible to clients).
    #[serde(default)]
    pub node: KdcNodeSettings,
}

/// Realm → account domain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAccounts {
    /// Realms and domains as clients write them (case-insensitive) → the account domain in
    /// the decoy persona (empty: accounts without a domain). Keys and values may use
    /// `{{fact}}` placeholders. A realm not listed is passed as written.
    #[serde(default)]
    pub domains: BTreeMap<String, String>,
}

/// Node-side settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdcNodeSettings {
    /// Longest persona pacing delay honoured before a datagram reply, in milliseconds.
    #[serde(default = "default_delay_cap")]
    pub max_reply_delay_ms: u64,
    /// Aggregation of datagram telemetry.
    #[serde(default)]
    pub events: AggregationSettings,
    /// Issued-ticket records kept in memory to trace presented tickets to their session
    /// (they are also kept in the node's state store, the most recent 1024 reloaded).
    #[serde(default = "default_ticket_records")]
    pub max_ticket_records: usize,
}

fn default_ticket_records() -> usize {
    65_536
}

impl Default for KdcNodeSettings {
    fn default() -> Self {
        Self {
            max_reply_delay_ms: default_delay_cap(),
            events: AggregationSettings::default(),
            max_ticket_records: default_ticket_records(),
        }
    }
}

impl KerberosDescriptor {
    /// Parses and checks a descriptor.
    pub fn parse(text: &str) -> Result<Self, String> {
        let d: Self = crate::shared::descriptor::parse_yaml("kerberos descriptor", text)?;
        d.node.events.validate()?;
        if d.bridge.event_queue == 0 {
            return Err("bridge.event_queue must be positive".into());
        }
        if d.node.max_reply_delay_ms > 60_000 {
            return Err("node.max_reply_delay_ms must be at most 60000".into());
        }
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_refuses_unknown_fields() {
        let d = KerberosDescriptor::parse("persona: a\ndirectory: b\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.node.max_reply_delay_ms, 2_000);
        assert!(KerberosDescriptor::parse("persona: a\ndirectory: b\nkeys: x\n").is_err());
        assert!(
            KerberosDescriptor::parse(
                "persona: a\ndirectory: b\nnode: { max_reply_delay_ms: 999999 }\n"
            )
            .is_err()
        );
    }
}
