//! The `snmp` service descriptor. Facts, basis names and descriptor loading come from the
//! shared modules (`crate::shared::facts`, `crate::shared::descriptor`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::services::DecoyContext;
use crate::shared::datagram::DatagramSettings;
use crate::shared::facts::MissingFact;

pub use crate::shared::descriptor::{load_text as load, parse_yaml_as_json as parse_yaml};
pub use crate::shared::facts::{BasisName, FactSource, decoy_fact};

/// The `snmp` service descriptor: `descriptor("snmp", <profile name>)`.
///
/// ```yaml
/// persona: vpn-gw-snmp            # descriptor("snmp-persona", …): rsh-proto-snmp persona
/// tree: vpn-gw-tree               # descriptor("snmp-tree", …): rsh-snmp-tree/1 document
/// # walk: vpn-gw-walk             # or descriptor("snmp-walk", …): `snmpwalk -On` text to import
/// facts:                          # persona facts set per decoy (optional)
///   sysName: { decoy_fact: host.name }
///   serial: { kept: { octets: 8 } }
/// community_accounts: [snmp-ro]   # persona accounts whose password is a community
/// basis: exact                    # rshoney.response basis of answers (default synthetic)
/// node: { max_fold_delay_ms: 2000, events: { window_ms: 60000 } }   # optional
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnmpServiceDescriptor {
    /// Name of the engine persona (`snmp-persona` descriptor).
    pub persona: String,
    /// Name of the object tree (`snmp-tree` descriptor).
    #[serde(default)]
    pub tree: Option<String>,
    /// Name of a numeric walk to import instead (`snmp-walk` descriptor).
    #[serde(default)]
    pub walk: Option<String>,
    /// Persona facts overridden per decoy.
    #[serde(default)]
    pub facts: BTreeMap<String, FactSource>,
    /// Persona accounts (service `snmp`) whose password the agent accepts as a community
    /// when the engine persona has `policy_access`.
    #[serde(default)]
    pub community_accounts: Vec<String>,
    /// Basis of answers in events.
    #[serde(default)]
    pub basis: BasisName,
    /// Node-side bounds.
    #[serde(default)]
    pub node: DatagramSettings,
}

/// Resolves the per-decoy facts of a descriptor. Missing decoy facts are reported as
/// warnings (the persona keeps its own value); kept facts are generated once per decoy.
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, String>, String> {
    crate::shared::facts::resolve_facts(ctx, kept_kind, facts, MissingFact::Warn(warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn descriptor_parses_and_rejects_unknown_fields() {
        let d: SnmpServiceDescriptor = parse_yaml(
            "snmp",
            "persona: p\ntree: t\nfacts:\n  sysName: { decoy_fact: host.name }\n  serial: { kept: { octets: 8 } }\n  x: { value: y }\ncommunity_accounts: [ro]\nbasis: exact\nnode: { max_fold_delay_ms: 10, events: { window_ms: 5 } }\n",
        )
        .expect("descriptor");
        assert_eq!(d.basis, BasisName::Exact);
        assert_eq!(d.node.max_fold_delay_ms, 10);
        assert_eq!(d.node.events.window_ms, 5);
        assert_eq!(d.facts.get("serial"), Some(&FactSource::Kept { octets: 8 }));
        assert!(parse_yaml::<SnmpServiceDescriptor>("snmp", "persona: p\nbogus: 1\n").is_err());
    }

    #[test]
    fn decoy_facts_by_path() {
        let v: Value = serde_json::json!({"host": {"name": "gw", "n": 3, "l": ["a", "b"]}});
        assert_eq!(decoy_fact(&v, "host.name").as_deref(), Some("gw"));
        assert_eq!(decoy_fact(&v, "host.n").as_deref(), Some("3"));
        assert_eq!(decoy_fact(&v, "host.l.1").as_deref(), Some("b"));
        assert_eq!(decoy_fact(&v, "host.missing"), None);
        assert_eq!(decoy_fact(&v, "host"), None);
    }
}
