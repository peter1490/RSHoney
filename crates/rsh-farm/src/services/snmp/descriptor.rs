//! The `snmp` service descriptor and the pieces shared with the `ike` service: fact sources,
//! response basis names, and the loading helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::datagram::DatagramSettings;
use crate::events::Basis;
use crate::services::DecoyContext;

/// How answers are labelled in events (`rshoney.response`): what the descriptor's documents
/// were made from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasisName {
    /// Captured from the reference system (object tree from its walk, persona from its
    /// captures).
    Exact,
    /// Validated class behaviour.
    Class,
    /// Nearest answer.
    Degraded,
    /// Written without a reference (the default: nothing claims otherwise).
    #[default]
    Synthetic,
}

impl BasisName {
    /// The farm's basis.
    pub fn basis(self) -> Basis {
        match self {
            BasisName::Exact => Basis::Exact,
            BasisName::Class => Basis::Class,
            BasisName::Degraded => Basis::Degraded,
            BasisName::Synthetic => Basis::Synthetic,
        }
    }
}

/// Where a persona fact comes from, per decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FactSource {
    /// A value of the decoy's runtime fact tree, by dotted path (`host.name`).
    DecoyFact(String),
    /// `octets` random bytes in lower-case hex, generated once per decoy and kept across
    /// restarts (for example the seed of a derived SNMP engine identifier).
    Kept {
        /// Number of random bytes (1 to 64).
        octets: u8,
    },
    /// A literal value.
    Value(String),
}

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

/// Parses a YAML (or JSON) descriptor, naming it in errors. The text goes through a JSON
/// value first, so enums are written as maps (`{ kept: { octets: 8 } }`), as in the engine
/// personas of rsh-proto-snmp.
pub fn parse_yaml<T: serde::de::DeserializeOwned>(what: &str, text: &str) -> Result<T, String> {
    let v: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("{what}: {e}"))?;
    serde_json::from_value(v).map_err(|e| format!("{what}: {e}"))
}

/// Text of a catalogue descriptor, with a message naming what is missing.
pub fn load(ctx: &DecoyContext<'_>, kind: &str, name: &str) -> Result<String, String> {
    ctx.catalog
        .descriptor(kind, name)
        .map_err(|e| format!("{kind}/{name}: {e}"))
}

/// The value at a dotted path of the decoy's fact tree, as text.
pub fn decoy_fact(facts: &Value, path: &str) -> Option<String> {
    let mut v = facts;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        v = match v {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Resolves the per-decoy facts of a descriptor. Missing decoy facts are reported as
/// warnings (the persona keeps its own value); kept facts are generated once per decoy.
pub fn resolve_facts(
    ctx: &DecoyContext<'_>,
    kept_kind: &str,
    facts: &BTreeMap<String, FactSource>,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (name, source) in facts {
        let value = match source {
            FactSource::Value(v) => v.clone(),
            FactSource::DecoyFact(path) => match decoy_fact(ctx.facts, path) {
                Some(v) => v,
                None => {
                    warnings.push(format!(
                        "fact {name}: decoy fact {path:?} not found; the persona's value is kept"
                    ));
                    continue;
                }
            },
            FactSource::Kept { octets } => {
                if *octets == 0 || *octets > 64 {
                    return Err(format!("fact {name}: kept octets must be 1 to 64"));
                }
                if !plain(name) {
                    return Err(format!(
                        "fact {name:?}: a kept fact needs a plain name (letters, digits, '-', '_')"
                    ));
                }
                let env = ctx.shared.env.clone();
                let n = usize::from(*octets);
                let bytes = ctx
                    .catalog
                    .persistent(kept_kind, &format!("{}-{name}", ctx.decoy.id), &mut || {
                        let mut b = vec![0u8; n];
                        env.fill_random(&mut b);
                        b
                    })
                    .map_err(|e| format!("fact {name}: {e}"))?;
                hex::encode(bytes)
            }
        };
        out.insert(name.clone(), value);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
