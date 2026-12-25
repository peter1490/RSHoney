//! The LDAP service descriptor (catalogue kind `ldap`, named after the surface's profile).
//!
//! It names the documents that make up the directory surface of a decoy — the engine persona
//! (kind `ldap-persona`), the directory (kind `ldap-directory`), optionally the
//! enumeration-shape table (kind `ldap-shapes`) — and the per-decoy facts their `{{name}}`
//! placeholders take. Nothing in it is a protocol constant: every byte a client sees comes
//! from the documents it names (rule R1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::shared::facts::{BasisName, FactSource};
use crate::shared::pump::BridgeLimits;
use crate::shared::tls::TlsRef;
use crate::shared::window::AggregationSettings;

/// Catalogue kind of the service descriptor.
pub const KIND: &str = "ldap";
/// Catalogue kind of engine personas.
pub const PERSONA_KIND: &str = "ldap-persona";
/// Catalogue kind of directories.
pub const DIRECTORY_KIND: &str = "ldap-directory";
/// Catalogue kind of enumeration-shape tables.
pub const SHAPES_KIND: &str = "ldap-shapes";

/// `ldap` descriptor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapDescriptor {
    /// Engine persona (`ldap-persona/<name>`): root entry, texts, limits, binds, SASL,
    /// controls, extended operations, paging, referrals, CLDAP policy.
    pub persona: String,
    /// Directory (`ldap-directory/<name>`): schema, naming contexts, entries, honeytokens.
    pub directory: String,
    /// Directory entries taken from the persona's world, added to `directory` (whose own
    /// entries win).
    #[serde(default)]
    pub world: Option<crate::catalog::world::directory::WorldDirectory>,
    /// Enumeration-shape table (`ldap-shapes/<name>`); absent: the engine's heuristic table.
    #[serde(default)]
    pub shapes: Option<String>,
    /// Values of the `{{name}}` placeholders of the persona and the directory, per decoy.
    #[serde(default)]
    pub facts: BTreeMap<String, FactSource>,
    /// Per-port documents (a global catalogue on another port, for instance).
    #[serde(default)]
    pub by_port: BTreeMap<u16, PortDocuments>,
    /// TLS for LDAPS and StartTLS when the surface has no `tls` block.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// NTLM persona for the SASL and vendor token exchanges the engine persona offers.
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// How bind names map to the decoy persona's accounts.
    #[serde(default)]
    pub accounts: AccountMapping,
    /// What the documents were made from (`rshoney.response.basis`).
    #[serde(default)]
    pub basis: BasisName,
    /// Engine-to-bus bridge.
    #[serde(default)]
    pub bridge: BridgeLimits,
    /// Node-side settings (not visible to clients).
    #[serde(default)]
    pub node: NodeSettings,
}

/// Documents of one port, replacing the descriptor's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortDocuments {
    /// Engine persona.
    #[serde(default)]
    pub persona: Option<String>,
    /// Directory.
    #[serde(default)]
    pub directory: Option<String>,
    /// TLS.
    #[serde(default)]
    pub tls: Option<TlsRef>,
}

/// How a bind name designates one of the decoy persona's accounts (whose passwords decide).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountMapping {
    /// For binds by DN: the attribute of the directory entry whose value is the account name
    /// (`uid`, `sAMAccountName`). Absent: DN binds match no account.
    #[serde(default)]
    pub dn_attribute: Option<String>,
    /// DNs that name an account without being entries of the directory (a server's
    /// configured administrator, such as OpenLDAP's `rootdn`), DN → account name. They are
    /// compared as the directory normalises DNs. Keys and values may use `{{fact}}`
    /// placeholders.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    /// Domains as clients write them (`CORP` in `CORP\alice`, `corp.example` in
    /// `alice@corp.example`; case-insensitive) → the account domain in the persona (empty:
    /// accounts without a domain). Keys and values may use `{{fact}}` placeholders. A domain
    /// not listed is passed as written.
    #[serde(default)]
    pub domains: BTreeMap<String, String>,
    /// Accounts whose password is a honeytoken planted elsewhere (a Kerberos roasting bait,
    /// for instance): account name (case-insensitive) → honeytoken id. An accepted bind with
    /// that account is a `tripped` event for the token, with the same keyed hash as its
    /// emission.
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
}

/// Node-side settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSettings {
    /// Aggregation of CLDAP telemetry.
    #[serde(default)]
    pub events: AggregationSettings,
}

impl LdapDescriptor {
    /// Parses and checks a descriptor.
    pub fn parse(text: &str) -> Result<Self, String> {
        let d: Self = crate::shared::descriptor::parse_yaml("ldap descriptor", text)?;
        d.node.events.validate()?;
        if d.bridge.event_queue == 0 {
            return Err("bridge.event_queue must be positive".into());
        }
        Ok(d)
    }

    /// Persona name for `port`.
    pub fn persona_for(&self, port: u16) -> &str {
        self.by_port
            .get(&port)
            .and_then(|p| p.persona.as_deref())
            .unwrap_or(&self.persona)
    }

    /// Directory name for `port`.
    pub fn directory_for(&self, port: u16) -> &str {
        self.by_port
            .get(&port)
            .and_then(|p| p.directory.as_deref())
            .unwrap_or(&self.directory)
    }

    /// TLS for `port`.
    pub fn tls_for(&self, port: u16) -> Option<&TlsRef> {
        self.by_port
            .get(&port)
            .and_then(|p| p.tls.as_ref())
            .or(self.tls.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_refused() {
        assert!(LdapDescriptor::parse("persona: a\ndirectory: b\nbanner: x\n").is_err());
        let d = LdapDescriptor::parse(
            "persona: a\ndirectory: b\nby_port: { 3268: { persona: gc } }\naccounts: { dn_attribute: uid, domains: { CORP: CORP } }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.persona_for(3268), "gc");
        assert_eq!(d.persona_for(389), "a");
        assert_eq!(d.directory_for(3268), "b");
        assert!(d.tls_for(389).is_none());
    }

    #[test]
    fn node_settings_are_checked() {
        assert!(
            LdapDescriptor::parse("persona: a\ndirectory: b\nnode: { events: { burst: 0 } }\n")
                .is_err()
        );
        assert!(
            LdapDescriptor::parse("persona: a\ndirectory: b\nbridge: { event_queue: 0 }\n")
                .is_err()
        );
    }
}
