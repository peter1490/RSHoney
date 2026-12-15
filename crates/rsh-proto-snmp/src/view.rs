//! MIB views (RFC 3415 view tree families) and view-restricted traversal of the store.

use crate::oid::Oid;
use crate::persona::{PersonaError, ViewDesc, parse_hex};
use crate::store::ObjectStore;

#[derive(Clone, Debug)]
struct Family {
    subtree: Vec<u32>,
    /// One flag per sub-identifier of `subtree`: true = must match.
    exact: Vec<bool>,
    wildcard: bool,
    included: bool,
}

impl Family {
    fn matches(&self, oid: &[u32]) -> bool {
        if oid.len() < self.subtree.len() {
            return false;
        }
        self.subtree
            .iter()
            .zip(oid)
            .zip(&self.exact)
            .all(|((s, o), exact)| !exact || s == o)
    }
}

/// A compiled view.
#[derive(Clone, Debug, Default)]
pub struct View {
    families: Vec<Family>,
    has_wildcards: bool,
}

/// Outcome of a view-restricted search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Store position of the next visible instance.
    Found(usize),
    /// No visible instance after the start (end of the view).
    End,
}

impl View {
    /// Compiles a view description.
    pub fn compile(desc: &ViewDesc) -> Result<Self, PersonaError> {
        let mut families = Vec::new();
        let mut has_wildcards = false;
        for f in &desc.families {
            let mask = match &f.mask {
                Some(m) => parse_hex(m)?,
                None => Vec::new(),
            };
            let exact: Vec<bool> = (0..f.subtree.len())
                .map(|i| {
                    let byte = mask.get(i / 8).copied().unwrap_or(0xFF);
                    byte & (0x80 >> (i % 8)) != 0
                })
                .collect();
            let wildcard = exact.iter().any(|e| !e);
            has_wildcards |= wildcard;
            families.push(Family {
                subtree: f.subtree.arcs().to_vec(),
                exact,
                wildcard,
                included: f.included,
            });
        }
        Ok(View {
            families,
            has_wildcards,
        })
    }

    /// A view that contains everything (for tests and tools).
    pub fn everything() -> Self {
        View {
            families: vec![
                Family {
                    subtree: vec![0],
                    exact: vec![true],
                    wildcard: false,
                    included: true,
                },
                Family {
                    subtree: vec![1],
                    exact: vec![true],
                    wildcard: false,
                    included: true,
                },
                Family {
                    subtree: vec![2],
                    exact: vec![true],
                    wildcard: false,
                    included: true,
                },
            ],
            has_wildcards: false,
        }
    }

    /// The deciding family: the longest matching subtree, then the lexicographically
    /// greatest (RFC 3415 §5, vacmViewTreeFamilyTable).
    fn decide(&self, oid: &[u32]) -> Option<&Family> {
        let mut best: Option<&Family> = None;
        for f in &self.families {
            if !f.matches(oid) {
                continue;
            }
            best = match best {
                None => Some(f),
                Some(b) => {
                    if f.subtree.len() > b.subtree.len()
                        || (f.subtree.len() == b.subtree.len() && f.subtree > b.subtree)
                    {
                        Some(f)
                    } else {
                        Some(b)
                    }
                }
            };
        }
        best
    }

    /// Whether `oid` is in the view.
    pub fn contains(&self, oid: &[u32]) -> bool {
        self.decide(oid).is_some_and(|f| f.included)
    }

    /// Smallest store position at or after the start of an included family whose subtree
    /// sorts after `key`, bounded by `limit`.
    fn next_included_start(&self, store: &ObjectStore, key: &[u32], limit: usize) -> usize {
        let mut best = limit;
        for f in &self.families {
            if f.included && f.subtree.as_slice() > key {
                best = best.min(store.lower_bound(&f.subtree));
            }
        }
        best
    }

    /// The first visible instance at or after store position `start`. Excluded subtrees
    /// and gaps between families are skipped by binary search; views with masked families
    /// fall back to linear stepping, bounded by `scan_budget` (exhausting it ends the view).
    pub fn next_visible(&self, store: &ObjectStore, start: usize, scan_budget: usize) -> Next {
        let mut i = start;
        let mut budget = scan_budget;
        while let Some(entry) = store.at(i) {
            let key = entry.oid;
            match self.decide(key) {
                Some(f) if f.included => return Next::Found(i),
                Some(f) if !f.wildcard && !self.has_wildcards => {
                    let end = store.subtree_end(&f.subtree);
                    i = self.next_included_start(store, key, end).max(i + 1);
                }
                None if !self.has_wildcards => {
                    let target = self.next_included_start(store, key, usize::MAX);
                    if target == usize::MAX {
                        return Next::End;
                    }
                    i = target.max(i + 1);
                }
                _ => {
                    if budget == 0 {
                        return Next::End;
                    }
                    budget -= 1;
                    i += 1;
                }
            }
        }
        Next::End
    }
}

/// Convenience: whether `oid` is in `view`.
pub fn in_view(view: &View, oid: &Oid) -> bool {
    view.contains(oid.arcs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::FamilyDesc;
    use crate::store::{InstanceDesc, Scalar, TREE_FORMAT, TreeDescriptor};
    use crate::value::{ValueEncoding, ValueType};

    fn store(oids: &[&str]) -> ObjectStore {
        let desc = TreeDescriptor {
            format: TREE_FORMAT.into(),
            source: "t".into(),
            objects: vec![],
            instances: oids
                .iter()
                .map(|o| InstanceDesc {
                    oid: o.parse().unwrap(),
                    value_type: ValueType::Integer,
                    value: Some(Scalar::Int(1)),
                    hex: None,
                    raw: None,
                    dynamic: None,
                    note: None,
                })
                .collect(),
        };
        let enc: ValueEncoding = serde_json::from_str(
            r#"{"length":"minimal","integer":"minimal","unsigned":{"leading_zero":true,"min_octets":0},"oid":{"empty":"zero_length","single_arc":"times40"}}"#,
        )
        .unwrap();
        ObjectStore::from_descriptor(&desc, &enc).unwrap().0
    }

    fn fam(s: &str, inc: bool, mask: Option<&str>) -> FamilyDesc {
        FamilyDesc {
            subtree: s.parse().unwrap(),
            mask: mask.map(Into::into),
            included: inc,
        }
    }

    #[test]
    fn excluded_subtree_with_included_island() {
        let s = store(&[
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.4.1.5.1",
            "1.3.6.1.4.1.9.1",
            "1.3.6.1.4.1.9.2",
            "1.3.6.1.6.1",
        ]);
        let v = View::compile(&ViewDesc {
            families: vec![
                fam("1.3.6.1", true, None),
                fam("1.3.6.1.4", false, None),
                fam("1.3.6.1.4.1.9", true, None),
            ],
        })
        .unwrap();
        assert_eq!(v.next_visible(&s, 0, 10), Next::Found(0));
        assert_eq!(v.next_visible(&s, 1, 10), Next::Found(2));
        assert_eq!(v.next_visible(&s, 4, 10), Next::Found(4));
        assert!(!v.contains(&[1, 3, 6, 1, 4, 1, 5, 1]));
    }

    #[test]
    fn gaps_and_end() {
        let s = store(&["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.2.1.0", "1.3.6.1.6.1"]);
        let v = View::compile(&ViewDesc {
            families: vec![fam("1.3.6.1.2.1.1", true, None)],
        })
        .unwrap();
        assert_eq!(v.next_visible(&s, 0, 10), Next::Found(0));
        assert_eq!(v.next_visible(&s, 1, 10), Next::End);
    }

    #[test]
    fn masked_family_rows() {
        // ifDescr column, only row 2 (mask ff:c0 = first 10 arcs exact; arc 11 wildcard).
        let s = store(&[
            "1.3.6.1.2.1.2.2.1.2.1",
            "1.3.6.1.2.1.2.2.1.2.2",
            "1.3.6.1.2.1.2.2.1.3.2",
        ]);
        let v = View::compile(&ViewDesc {
            families: vec![fam("1.3.6.1.2.1.2.2.1.1.2", true, Some("ff:a0"))],
        })
        .unwrap();
        // mask ff:a0 → arcs 0..8 exact, arc 9 wildcard, arc 10 exact.
        assert!(v.contains(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2]));
        assert!(!v.contains(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]));
        assert_eq!(v.next_visible(&s, 0, 10), Next::Found(1));
        assert_eq!(v.next_visible(&s, 2, 10), Next::Found(2));
        assert_eq!(v.next_visible(&s, 0, 0), Next::End);
    }
}
