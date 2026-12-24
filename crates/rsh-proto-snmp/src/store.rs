//! The object store: a sorted, immutable tree of object instances, each with the exact
//! value encoding it had on the reference device.
//!
//! Storage is compact (two arenas and a fixed-size record per instance) so that hundreds of
//! thousands of instances load once and serve get-next by binary search, with no per-request
//! loading. Static values are kept as their final encoded element (either replayed verbatim
//! from the descriptor's `raw` field or encoded once with the persona's value encoding).
//! Dynamic values are declared rules evaluated by the agent.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::oid::Oid;
use crate::persona::parse_hex;
use crate::stats::StatCounter;
use crate::value::{Value, ValueEncoding, ValueType};

/// Descriptor format identifier.
pub const TREE_FORMAT: &str = "rsh-snmp-tree/1";

/// A scalar in a descriptor: text or number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    /// A signed number.
    Int(i64),
    /// An unsigned number too large for `i64`.
    UInt(u64),
    /// Text.
    Text(String),
}

/// A dynamic value rule (declared data, evaluated by the agent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum DynamicRule {
    /// Hundredths of a second since a persona clock's origin (TimeTicks, wraps at 2^32).
    Uptime {
        /// Clock name.
        clock: String,
    },
    /// A persona counter series, optionally divided (packets from octets), wrapped to the
    /// instance type's width.
    Series {
        /// Series name.
        series: String,
        /// Divisor applied to the series value.
        divisor: Option<u64>,
    },
    /// Text from persona facts: `${fact}` placeholders (`$$` for a dollar sign). For an
    /// ip-address instance the result is parsed as a dotted quad.
    Template {
        /// Template.
        template: String,
    },
    /// DateAndTime (RFC 2579) of the decoy's clock.
    DateAndTime {
        /// Offset from UTC in minutes.
        utc_offset_minutes: i16,
        /// Emit the 11-octet form with the zone (else 8 octets, local time).
        with_zone: bool,
    },
    /// The decoy's clock as C `ctime` prints it (`Wed Dec 23 20:56:06 2026`).
    Ctime {
        /// Offset from UTC in minutes.
        utc_offset_minutes: i16,
    },
    /// A value drawn uniformly in `[base - spread, base + spread]` at each read.
    Jitter {
        /// Centre.
        base: i64,
        /// Half-width.
        spread: u32,
    },
    /// snmpEngineID.
    EngineId,
    /// snmpEngineBoots.
    EngineBoots,
    /// snmpEngineTime.
    EngineTime,
    /// One of the agent's statistics counters.
    Stat {
        /// Counter.
        counter: StatCounter,
    },
}

/// One instance in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceDesc {
    /// Instance identifier.
    pub oid: Oid,
    /// Value type.
    #[serde(rename = "type")]
    pub value_type: ValueType,
    /// Value as text or number, interpreted per type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Scalar>,
    /// Content octets in hex (octet strings, opaque, addresses, other types).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    /// The whole encoded element in hex, replayed verbatim (wins over `value` and `hex`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// Dynamic rule (wins over static values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<DynamicRule>,
    /// Free text (importer flags, provenance).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An object tree descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeDescriptor {
    /// Must be [`TREE_FORMAT`].
    pub format: String,
    /// Provenance (capture identifier, tool, date) or the UNVERIFIED marker.
    pub source: String,
    /// Registered objects (scalars and columns) for noSuchInstance classification.
    #[serde(default)]
    pub objects: Vec<Oid>,
    /// Names that are noSuchInstance themselves while names below them are not (a table
    /// registered as a whole, say).
    #[serde(default)]
    pub exact_objects: Vec<Oid>,
    /// Instances, in any order.
    pub instances: Vec<InstanceDesc>,
    /// The snmpEngineID, in hex, that identifiers indexed by it were recorded with
    /// (usmUserTable is). The agent presents those instances under its own engine id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_id: Option<String>,
}

impl TreeDescriptor {
    /// Parses YAML or JSON.
    pub fn from_yaml(text: &str) -> Result<Self, StoreError> {
        crate::persona::from_yaml(text).map_err(StoreError::Parse)
    }
}

/// Store construction failure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Could not deserialise.
    #[error("tree parse error: {0}")]
    Parse(String),
    /// Wrong format identifier.
    #[error("unsupported tree format {0:?}")]
    Format(String),
    /// The same instance twice.
    #[error("duplicate instance {0}")]
    Duplicate(Oid),
    /// A value that does not fit its type.
    #[error("instance {oid}: {reason}")]
    BadValue {
        /// Instance.
        oid: Oid,
        /// Why.
        reason: String,
    },
    /// More data than the compact layout addresses.
    #[error("tree too large")]
    TooLarge,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    arc_off: u32,
    arc_len: u8,
    tag: u8,
    rule: u32,
    val_off: u32,
    val_len: u32,
}

const NO_RULE: u32 = u32::MAX;

/// A stored instance as seen by the agent.
#[derive(Clone, Copy, Debug)]
pub struct StoredRef<'a> {
    /// Instance identifier.
    pub oid: &'a [u32],
    /// Identifier octet of the value type.
    pub tag: u8,
    /// Pre-encoded value element (empty for dynamic instances).
    pub encoded: &'a [u8],
    /// Index of the dynamic rule, if any.
    pub rule: Option<usize>,
}

/// The immutable object store.
#[derive(Clone, Debug, Default)]
pub struct ObjectStore {
    arcs: Vec<u32>,
    values: Vec<u8>,
    entries: Vec<Entry>,
    rules: Vec<DynamicRule>,
    objects: Vec<Oid>,
    exact_objects: BTreeSet<Vec<u32>>,
    engine_id: Vec<u8>,
}

fn parse_u64(s: &Scalar) -> Option<u64> {
    match s {
        Scalar::Int(i) => u64::try_from(*i).ok(),
        Scalar::UInt(u) => Some(*u),
        Scalar::Text(t) => t.trim().parse().ok(),
    }
}

/// Builds the static value of an instance.
pub fn instance_value(d: &InstanceDesc) -> Result<Value, StoreError> {
    let bad = |reason: &str| StoreError::BadValue {
        oid: d.oid.clone(),
        reason: reason.to_owned(),
    };
    let hex_bytes = || -> Result<Option<Vec<u8>>, StoreError> {
        match &d.hex {
            Some(h) => parse_hex(h).map(Some).map_err(|e| bad(&e.to_string())),
            None => Ok(None),
        }
    };
    let text = || match &d.value {
        Some(Scalar::Text(t)) => Some(t.clone()),
        Some(Scalar::Int(i)) => Some(i.to_string()),
        Some(Scalar::UInt(u)) => Some(u.to_string()),
        None => None,
    };
    let u32v = || -> Result<u32, StoreError> {
        let v = d.value.as_ref().ok_or_else(|| bad("missing value"))?;
        parse_u64(v)
            .and_then(|x| u32::try_from(x).ok())
            .ok_or_else(|| bad("not an unsigned 32-bit value"))
    };
    Ok(match d.value_type {
        ValueType::Integer => {
            let v = match &d.value {
                Some(Scalar::Int(i)) => *i,
                Some(Scalar::Text(t)) => t.trim().parse().map_err(|_| bad("not an integer"))?,
                _ => return Err(bad("not an integer")),
            };
            Value::Integer(v)
        }
        ValueType::OctetString => match hex_bytes()? {
            Some(b) => Value::OctetString(b.into()),
            None => Value::OctetString(text().unwrap_or_default().into_bytes().into()),
        },
        ValueType::Null => Value::Null,
        ValueType::Oid => {
            let t = text().ok_or_else(|| bad("missing identifier"))?;
            Value::ObjectId(t.parse().map_err(|_| bad("bad identifier"))?)
        }
        ValueType::IpAddress => match hex_bytes()? {
            Some(b) => Value::IpAddress(b.into()),
            None => {
                let t = text().ok_or_else(|| bad("missing address"))?;
                let a: std::net::Ipv4Addr = t.trim().parse().map_err(|_| bad("bad address"))?;
                Value::IpAddress(a.octets().to_vec().into())
            }
        },
        ValueType::Counter32 => Value::Counter32(u32v()?),
        ValueType::Gauge32 => Value::Gauge32(u32v()?),
        ValueType::Timeticks => Value::TimeTicks(u32v()?),
        ValueType::Counter64 => {
            let v = d.value.as_ref().ok_or_else(|| bad("missing value"))?;
            Value::Counter64(parse_u64(v).ok_or_else(|| bad("not an unsigned 64-bit value"))?)
        }
        ValueType::Opaque => Value::Opaque(hex_bytes()?.unwrap_or_default().into()),
        ValueType::NsapAddress | ValueType::Uinteger32 => {
            let content = match hex_bytes()? {
                Some(b) => b,
                None if d.value_type == ValueType::Uinteger32 => crate::ber::encode_unsigned(
                    u64::from(u32v()?),
                    crate::ber::UnsignedForm {
                        leading_zero: true,
                        min_octets: 0,
                    },
                ),
                None => Vec::new(),
            };
            Value::Other {
                tag: d.value_type.tag(),
                content: content.into(),
            }
        }
    })
}

impl ObjectStore {
    /// Builds a store, encoding static values with `enc`. Returns warnings (for example a
    /// `raw` element whose type differs from the declared type).
    pub fn from_descriptor(
        desc: &TreeDescriptor,
        enc: &ValueEncoding,
    ) -> Result<(Self, Vec<String>), StoreError> {
        if desc.format != TREE_FORMAT {
            return Err(StoreError::Format(desc.format.clone()));
        }
        let mut warnings = Vec::new();
        let mut order: Vec<usize> = (0..desc.instances.len()).collect();
        order.sort_by(|a, b| {
            let (x, y) = (desc.instances.get(*a), desc.instances.get(*b));
            x.map(|i| &i.oid).cmp(&y.map(|i| &i.oid))
        });
        let mut store = ObjectStore::default();
        let mut prev: Option<&Oid> = None;
        for idx in order {
            let Some(d) = desc.instances.get(idx) else {
                continue;
            };
            if prev == Some(&d.oid) {
                return Err(StoreError::Duplicate(d.oid.clone()));
            }
            prev = Some(&d.oid);
            let arc_off = u32::try_from(store.arcs.len()).map_err(|_| StoreError::TooLarge)?;
            let arc_len = u8::try_from(d.oid.len()).map_err(|_| StoreError::BadValue {
                oid: d.oid.clone(),
                reason: "more than 255 sub-identifiers".into(),
            })?;
            store.arcs.extend_from_slice(d.oid.arcs());
            let val_off = u32::try_from(store.values.len()).map_err(|_| StoreError::TooLarge)?;
            let mut tag = d.value_type.tag();
            let mut rule = NO_RULE;
            if let Some(r) = &d.dynamic {
                rule = u32::try_from(store.rules.len()).map_err(|_| StoreError::TooLarge)?;
                store.rules.push(r.clone());
            } else if let Some(raw) = &d.raw {
                let bytes = parse_hex(raw).map_err(|e| StoreError::BadValue {
                    oid: d.oid.clone(),
                    reason: e.to_string(),
                })?;
                match bytes.first() {
                    Some(&t) => {
                        if t != tag {
                            warnings.push(format!(
                                "{}: raw element tag {t:#04x} differs from declared type",
                                d.oid
                            ));
                        }
                        tag = t;
                    }
                    None => {
                        return Err(StoreError::BadValue {
                            oid: d.oid.clone(),
                            reason: "empty raw element".into(),
                        });
                    }
                }
                store.values.extend_from_slice(&bytes);
            } else {
                let v = instance_value(d)?;
                store.values.extend_from_slice(&v.encode(enc));
            }
            let val_len = u32::try_from(store.values.len() - val_off as usize)
                .map_err(|_| StoreError::TooLarge)?;
            store.entries.push(Entry {
                arc_off,
                arc_len,
                tag,
                rule,
                val_off,
                val_len,
            });
        }
        let objects: BTreeSet<Oid> = desc.objects.iter().cloned().collect();
        store.objects = objects.into_iter().collect();
        store.exact_objects = desc
            .exact_objects
            .iter()
            .map(|o| o.arcs().to_vec())
            .collect();
        if let Some(h) = &desc.engine_id {
            store.engine_id = parse_hex(h).map_err(|e| StoreError::Parse(e.to_string()))?;
        }
        Ok((store, warnings))
    }

    /// This store with every identifier that carries the recorded engine id (as a
    /// length-prefixed index) carrying `engine_id` instead. `None` when there is nothing
    /// to change.
    pub(crate) fn reindexed(&self, engine_id: &[u8]) -> Option<ObjectStore> {
        if self.engine_id.is_empty() || self.engine_id == engine_id {
            return None;
        }
        let mut changed = false;
        let mut named: Vec<(Vec<u32>, Entry)> = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let mut name = self.key(e).to_vec();
            if let Some(renamed) = rename_engine_index(&name, &self.engine_id, engine_id) {
                name = renamed;
                changed = true;
            }
            named.push((name, *e));
        }
        if !changed {
            return None;
        }
        named.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = ObjectStore {
            arcs: Vec::with_capacity(self.arcs.len()),
            values: self.values.clone(),
            entries: Vec::with_capacity(named.len()),
            rules: self.rules.clone(),
            objects: self.objects.clone(),
            exact_objects: self.exact_objects.clone(),
            engine_id: engine_id.to_vec(),
        };
        for (name, mut e) in named {
            e.arc_off = u32::try_from(out.arcs.len()).ok()?;
            e.arc_len = u8::try_from(name.len()).ok()?;
            out.arcs.extend_from_slice(&name);
            out.entries.push(e);
        }
        Some(out)
    }

    /// The engine id the identifiers indexed by one were recorded with (empty: none).
    pub(crate) fn recorded_engine_id(&self) -> &[u8] {
        &self.engine_id
    }

    /// Number of instances.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the store has no instance.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The dynamic rules, indexed by [`StoredRef::rule`].
    pub fn rules(&self) -> &[DynamicRule] {
        &self.rules
    }

    /// Registered objects.
    pub fn objects(&self) -> &[Oid] {
        &self.objects
    }

    fn key(&self, e: &Entry) -> &[u32] {
        let start = e.arc_off as usize;
        self.arcs
            .get(start..start + usize::from(e.arc_len))
            .unwrap_or(&[])
    }

    /// The instance at position `i`.
    pub fn at(&self, i: usize) -> Option<StoredRef<'_>> {
        let e = self.entries.get(i)?;
        let start = e.val_off as usize;
        Some(StoredRef {
            oid: self.key(e),
            tag: e.tag,
            encoded: self
                .values
                .get(start..start + e.val_len as usize)
                .unwrap_or(&[]),
            rule: (e.rule != NO_RULE).then_some(e.rule as usize),
        })
    }

    /// Position of an exact instance.
    pub fn find(&self, oid: &[u32]) -> Option<usize> {
        self.entries.binary_search_by(|e| self.key(e).cmp(oid)).ok()
    }

    /// First position whose identifier is greater than `oid`.
    pub fn next_after(&self, oid: &[u32]) -> usize {
        self.entries.partition_point(|e| self.key(e) <= oid)
    }

    /// First position whose identifier is greater than or equal to `oid`.
    pub fn lower_bound(&self, oid: &[u32]) -> usize {
        self.entries.partition_point(|e| self.key(e) < oid)
    }

    /// First position after every identifier that starts with `prefix`.
    pub fn subtree_end(&self, prefix: &[u32]) -> usize {
        self.entries.partition_point(|e| {
            let k = self.key(e);
            k < prefix || k.starts_with(prefix)
        })
    }

    /// Whether a get on `oid` (which has no instance) is noSuchInstance rather than
    /// noSuchObject.
    pub fn is_known_object(&self, oid: &[u32], infer_from_instances: bool) -> bool {
        if self.exact_objects.contains(oid) {
            return true;
        }
        // Declared registration points: any declared object that is a prefix of the name.
        let pos = self.objects.partition_point(|o| o.arcs() <= oid);
        for o in self.objects.get(..pos).unwrap_or(&[]).iter().rev().take(64) {
            if oid.starts_with(o.arcs()) {
                return true;
            }
        }
        if !infer_from_instances {
            return false;
        }
        // A stored instance is a proper prefix of the name.
        for n in 1..oid.len() {
            if self.find(oid.get(..n).unwrap_or(&[])).is_some() {
                return true;
            }
        }
        // A sibling instance shares the name's parent.
        if let Some((_, parent)) = oid.split_last()
            && !parent.is_empty()
        {
            let i = self.next_after(parent);
            if let Some(r) = self.at(i)
                && r.oid.len() == oid.len()
                && r.oid.starts_with(parent)
            {
                return true;
            }
            // Instances directly under the parent may come after deeper ones; scan the
            // subtree boundary only through the parent's direct children.
            let end = self.subtree_end(parent);
            let mut j = i;
            let mut budget = 64;
            while j < end && budget > 0 {
                if let Some(r) = self.at(j) {
                    if r.oid.len() == oid.len() {
                        return true;
                    }
                    // Skip the whole subtree of this child.
                    let child = r.oid.get(..parent.len() + 1).unwrap_or(&[]);
                    j = self.subtree_end(child).max(j + 1);
                } else {
                    break;
                }
                budget -= 1;
            }
        }
        false
    }
}

/// `name` with its length-prefixed index of the engine id `from` replaced by that of `to`.
/// `None` when it carries no such index, or would not fit 255 arcs.
pub(crate) fn rename_engine_index(name: &[u32], from: &[u8], to: &[u8]) -> Option<Vec<u32>> {
    let index = |id: &[u8]| -> Vec<u32> {
        std::iter::once(u32::try_from(id.len()).unwrap_or(u32::MAX))
            .chain(id.iter().map(|&b| u32::from(b)))
            .collect()
    };
    if from.is_empty() || from == to {
        return None;
    }
    let (from, to) = (index(from), index(to));
    let at = name.windows(from.len()).position(|w| w == from)?;
    let mut renamed = name.get(..at)?.to_vec();
    renamed.extend_from_slice(&to);
    renamed.extend_from_slice(name.get(at + from.len()..)?);
    u8::try_from(renamed.len()).is_ok().then_some(renamed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::{EmptyOidForm, IntegerForm, LengthForm, OidForm, SingleArcForm, UnsignedForm};

    fn enc() -> ValueEncoding {
        ValueEncoding {
            length: LengthForm::Minimal,
            integer: IntegerForm::Minimal,
            unsigned: UnsignedForm {
                leading_zero: true,
                min_octets: 0,
            },
            oid: OidForm {
                empty: EmptyOidForm::ZeroLength,
                single_arc: SingleArcForm::Times40,
            },
        }
    }

    fn inst(oid: &str, v: i64) -> InstanceDesc {
        InstanceDesc {
            oid: oid.parse().unwrap(),
            value_type: ValueType::Integer,
            value: Some(Scalar::Int(v)),
            hex: None,
            raw: None,
            dynamic: None,
            note: None,
        }
    }

    #[test]
    fn sorted_lookup_and_next() {
        let desc = TreeDescriptor {
            format: TREE_FORMAT.into(),
            source: "test".into(),
            objects: vec![],
            exact_objects: vec![],
            engine_id: None,
            instances: vec![
                inst("1.3.6.1.2.1.2.2.1.2.3", 3),
                inst("1.3.6.1.2.1.1.1.0", 1),
                inst("1.3.6.1.2.1.2.2.1.2.1", 2),
            ],
        };
        let (s, w) = ObjectStore::from_descriptor(&desc, &enc()).unwrap();
        assert!(w.is_empty());
        assert_eq!(s.len(), 3);
        assert_eq!(s.at(0).unwrap().oid, &[1, 3, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(s.find(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]), Some(1));
        assert_eq!(s.next_after(&[1, 3, 6, 1, 2, 1, 1, 1, 0]), 1);
        assert_eq!(s.next_after(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]), 2);
        assert_eq!(s.next_after(&[2]), 3);
        assert_eq!(s.subtree_end(&[1, 3, 6, 1, 2, 1, 1]), 1);
        // Hole at ifDescr.2: sibling instances exist, so noSuchInstance.
        assert!(s.is_known_object(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], true));
        assert!(s.is_known_object(&[1, 3, 6, 1, 2, 1, 1, 1, 0, 0], true));
        assert!(!s.is_known_object(&[1, 3, 6, 1, 2, 1, 1], true));
        assert!(!s.is_known_object(&[1, 3, 6, 1, 4, 1, 1, 0], true));
        assert!(!s.is_known_object(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], false));
    }

    #[test]
    fn duplicates_rejected() {
        let desc = TreeDescriptor {
            format: TREE_FORMAT.into(),
            source: "test".into(),
            objects: vec![],
            exact_objects: vec![],
            engine_id: None,
            instances: vec![inst("1.3.6", 1), inst("1.3.6", 2)],
        };
        assert!(matches!(
            ObjectStore::from_descriptor(&desc, &enc()),
            Err(StoreError::Duplicate(_))
        ));
    }
}
