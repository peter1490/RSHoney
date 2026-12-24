//! Choosing the entries a subtree search examines.
//!
//! An index may only narrow a search: every entry the filter matches has to be among the
//! candidates, or the answer would depend on which attributes are indexed.

use super::lossy;
use crate::filter::{Filter, SubstringPart};
use crate::schema::{self, OBJECT_CLASS_KEY};
use crate::store::{DirectoryStore, EntryId, IndexQuery};

/// The stored entries that can match `f`, from the indexes; `None` when the indexes do not
/// bound them and every entry in scope has to be examined.
pub(super) fn plan(f: &Filter, store: &dyn DirectoryStore) -> Option<Vec<EntryId>> {
    // A filter may name an indexed value thousands of times over: planning stops once it
    // has cost as much as looking at every entry twice.
    let mut allowance = store.len().saturating_mul(2).saturating_add(64);
    narrow(f, store, &mut allowance)
}

fn narrow(f: &Filter, store: &dyn DirectoryStore, allowance: &mut usize) -> Option<Vec<EntryId>> {
    if *allowance == 0 {
        return None;
    }
    *allowance -= 1;
    let schema = store.schema();
    let looked_up = |ids: Option<Vec<EntryId>>, allowance: &mut usize| {
        if let Some(ids) = &ids {
            *allowance = allowance.saturating_sub(ids.len());
        }
        ids
    };
    match f {
        Filter::Equality(a) => {
            let key = schema.canonical(&lossy(&a.attribute));
            // The index of a type does not hold the values of its subtypes.
            if !schema.subtypes(&key).is_empty() {
                return None;
            }
            let norm = schema.normalize(&key, &a.value)?;
            looked_up(
                store.index_lookup(&key, IndexQuery::Equal(&norm)),
                allowance,
            )
        }
        Filter::Substrings(s) => {
            let key = schema.canonical(&lossy(&s.attribute));
            let syntax = schema.syntax(&key);
            // objectClass is indexed by the class named, not by how it is spelled.
            if key == OBJECT_CLASS_KEY
                || !schema.subtypes(&key).is_empty()
                || !matches!(
                    syntax,
                    schema::Syntax::CaseIgnore | schema::Syntax::CaseExact | schema::Syntax::Octet
                )
            {
                return None;
            }
            let SubstringPart::Initial(init) = s.parts.first()? else {
                return None;
            };
            let norm = schema.normalize_syntax(syntax, init)?;
            if norm.is_empty() || norm.ends_with(b" ") {
                return None;
            }
            looked_up(
                store.index_lookup(&key, IndexQuery::Prefix(&norm)),
                allowance,
            )
        }
        Filter::And(items) => items
            .iter()
            .filter_map(|i| narrow(i, store, allowance))
            .min_by_key(Vec::len),
        Filter::Or(items) if !items.is_empty() => {
            let mut all = Vec::new();
            for i in items {
                all.extend(narrow(i, store, allowance)?);
            }
            all.sort_unstable();
            all.dedup();
            Some(all)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use proptest::prelude::*;

    use super::*;
    use crate::eval::{AttributeOptions, EntryView, Evaluator, MatchingPolicy, Tri, UnknownEval};
    use crate::filter::{Ava, Extensible, Substrings};
    use crate::octets::Octets;
    use crate::store::MemDirectory;

    /// Every attribute the filters below name is indexed, constructed ones included.
    const DIRECTORY: &str = r#"
schema:
  default_syntax: case_ignore
  attributes:
    - { name: objectClass, oid: 2.5.4.0 }
    - { name: name, oid: 2.5.4.41 }
    - { name: cn, aliases: [commonName], oid: 2.5.4.3, sup: name }
    - { name: sn, sup: name }
    - { name: uid }
    - { name: description, syntax: case_exact }
    - { name: member, syntax: dn }
    - { name: memberOf, syntax: dn }
    - { name: entryDN, syntax: dn, operational: true }
    - { name: employeeNumber, syntax: integer }
  matching_rules:
    - { oid: 1.2.3.1, names: [inChain], kind: in_chain }
    - { oid: 2.5.13.5, names: [caseExactMatch], kind: { equality: case_exact } }
  object_classes:
    - { name: top, oid: 2.5.6.0, kind: abstract }
    - { name: person, oid: 2.5.6.6, sup: [top] }
    - { name: organizationalPerson, oid: 2.5.6.7, sup: [person] }
    - { name: inetOrgPerson, oid: 2.16.840.1.113730.3.2.2, sup: [organizationalPerson] }
    - { name: posixAccount, kind: auxiliary, sup: [top] }
    - { name: groupOfNames, sup: [top] }
    - { name: domain, sup: [top] }
naming_contexts: ["dc=a"]
indexes: [objectClass, name, cn, sn, uid, description, member, memberOf, entryDN, employeeNumber]
constructed:
  - { kind: back_link, attribute: memberOf, forward: member }
  - { kind: dn, attribute: entryDN, operational: true }
entries:
  - { dn: "dc=a", attributes: { objectClass: [domain] } }
  - dn: "uid=ann,dc=a"
    attributes: { objectClass: [inetOrgPerson, posixAccount], uid: ann, cn: Ann A, sn: staff, description: One, employeeNumber: "7" }
  - dn: "uid=ben,dc=a"
    attributes: { objectClass: [2.5.6.6], uid: ben, cn: [Ben, Benjamin], employeeNumber: "12" }
  - dn: "uid=cat,dc=a"
    attributes: { objectClass: [ORGANIZATIONALPERSON], uid: cat, cn: cat, name: person, description: one }
  - dn: "uid=dan,dc=a"
    attributes: { uid: dan, cn: Dan }
  - dn: "cn=staff,dc=a"
    attributes: { objectClass: [groupOfNames], cn: staff, member: ["uid=ann,dc=a", "UID=Ben, DC=A"] }
  - dn: "cn=all,dc=a"
    attributes: { objectClass: [groupOfNames], cn: all, member: ["cn=staff,dc=a", "uid=dan,dc=a"] }
"#;

    const ATTRIBUTES: &[&str] = &[
        "objectClass",
        "OBJECTCLASS",
        "2.5.4.0",
        "cn",
        "commonName",
        "2.5.4.3",
        "cn;lang-en",
        "uid",
        "description",
        "member",
        "memberOf",
        "entryDN",
        "employeeNumber",
        "name",
        "2.5.4.41",
        "sn",
        "unlisted",
    ];

    const VALUES: &[&str] = &[
        "",
        "top",
        "person",
        "PERSON",
        " person ",
        "organizationalPerson",
        "inetOrgPerson",
        "posixAccount",
        "groupOfNames",
        "domain",
        "2.5.6.0",
        "2.5.6.6",
        "2.5.6.7",
        "2.16.840.1.113730.3.2.2",
        "zork",
        "ann",
        "Ann A",
        "ann  a",
        "ben",
        "Benjamin",
        "cat",
        "Dan",
        "staff",
        "all",
        "One",
        "one",
        "7",
        "12",
        "012",
        "uid=ann,dc=a",
        "uid=ben, dc=a",
        "cn=staff,dc=a",
        "cn=all,dc=a",
        "dc=a",
    ];

    fn attribute() -> impl Strategy<Value = Octets> {
        proptest::sample::select(ATTRIBUTES).prop_map(Octets::from)
    }

    fn value() -> impl Strategy<Value = Octets> {
        prop_oneof![
            8 => proptest::sample::select(VALUES).prop_map(Octets::from),
            1 => proptest::collection::vec(any::<u8>(), 0..6).prop_map(Octets),
        ]
    }

    /// A prefix of a value, so that substring filters match.
    fn part() -> impl Strategy<Value = Octets> {
        (value(), 0usize..6).prop_map(|(v, n)| Octets(v.0.into_iter().take(n + 1).collect()))
    }

    fn filter() -> impl Strategy<Value = Filter> {
        let leaf = prop_oneof![
            8 => (attribute(), value())
                .prop_map(|(attribute, value)| Filter::Equality(Ava { attribute, value })),
            1 => (attribute(), value())
                .prop_map(|(attribute, value)| Filter::Approx(Ava { attribute, value })),
            1 => (attribute(), value())
                .prop_map(|(attribute, value)| Filter::GreaterOrEqual(Ava { attribute, value })),
            1 => (attribute(), value())
                .prop_map(|(attribute, value)| Filter::LessOrEqual(Ava { attribute, value })),
            1 => attribute().prop_map(Filter::Present),
            3 => (attribute(), [(); 3].map(|()| proptest::option::of(part()))).prop_map(
                |(attribute, [initial, any, last])| {
                    let mut parts = Vec::new();
                    parts.extend(initial.map(SubstringPart::Initial));
                    parts.extend(any.map(SubstringPart::Any));
                    parts.extend(last.map(SubstringPart::Final));
                    Filter::Substrings(Substrings { attribute, parts })
                },
            ),
            2 => (
                proptest::option::of(attribute()),
                value(),
                proptest::sample::select(&[None, Some("inChain"), Some("caseExactMatch")][..]),
                proptest::option::of(any::<bool>()),
            )
                .prop_map(|(attribute, value, rule, dn_attributes)| {
                    Filter::Extensible(Extensible {
                        rule: rule.map(Octets::from),
                        attribute,
                        value,
                        dn_attributes,
                    })
                }),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Filter::And),
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Filter::Or),
                inner.prop_map(|f| Filter::Not(Box::new(f))),
            ]
        })
    }

    fn matches(
        dir: &MemDirectory,
        unknown: UnknownEval,
        f: &Filter,
        candidates: impl Iterator<Item = EntryId>,
    ) -> Vec<EntryId> {
        let policy = MatchingPolicy {
            unknown_attribute: unknown,
            unsupported_rule: unknown,
            approx: UnknownEval::Evaluate,
            objectclass_always_present: false,
            hidden_is_undefined: true,
            max_chain_depth: 8,
            max_chain_nodes: 64,
            unknown_object_class: unknown,
            attribute_options: AttributeOptions::Ignored,
            known_options: None,
            empty_assertion_undefined: false,
            compare_assertion_first: false,
            options_undefined_on_operational: false,
            unknown_present: UnknownEval::Evaluate,
            approx_algorithm: crate::eval::ApproxAlgorithm::Equality,
            ambiguous_name: None,
            ignore_dn_attributes: false,
            unmatched_attributes: Vec::new(),
            integer_form: Default::default(),
            invalid_time_is_earliest: false,
            blank_substrings_unmatched: false,
            dn_substrings_unmatched: false,
            numeric_descriptions_unmatched: false,
            unattributed_rule_unmatched: false,
            bit_rule_needs_numbers: false,
            unrecognised_option: UnknownEval::Undefined,
        };
        let none = |_: &str| false;
        let evaluator = Evaluator::new(dir, &policy, &none, SystemTime::UNIX_EPOCH, 1_000_000);
        candidates
            .filter(|&id| {
                dir.entry(id).is_some_and(|entry| {
                    evaluator.eval(
                        f,
                        EntryView {
                            entry,
                            id: Some(id),
                        },
                    ) == Ok(Tri::True)
                })
            })
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// The indexed answer is the unindexed one.
        #[test]
        fn indexed_equals_unindexed(
            f in filter(),
            unknown in prop_oneof![Just(UnknownEval::Evaluate), Just(UnknownEval::Undefined)],
        ) {
            let dir = MemDirectory::from_yaml(DIRECTORY).unwrap();
            let all = 0..dir.len() as EntryId;
            let unindexed = matches(&dir, unknown, &f, all);
            if let Some(candidates) = plan(&f, &dir) {
                let indexed = matches(&dir, unknown, &f, candidates.into_iter());
                prop_assert_eq!(indexed, unindexed, "{}", f);
            }
        }
    }

    /// The index of a supertype does not hold what its subtypes do.
    #[test]
    fn a_supertype_is_not_answered_from_its_own_index() {
        let dir = MemDirectory::from_yaml(DIRECTORY).unwrap();
        let attribute = || Octets::from("name");
        let value = || Octets::from("staff");
        let all = || 0..dir.len() as EntryId;
        for f in [
            Filter::Equality(Ava {
                attribute: attribute(),
                value: value(),
            }),
            Filter::Substrings(Substrings {
                attribute: attribute(),
                parts: vec![SubstringPart::Initial(value())],
            }),
        ] {
            let found = plan(&f, &dir).map_or_else(|| all().collect(), Vec::from_iter);
            let found = matches(&dir, UnknownEval::Undefined, &f, found.into_iter());
            assert_eq!(found.len(), 2, "{f}");
        }
    }

    #[test]
    fn classes_are_found_by_superclass_and_oid() {
        let dir = MemDirectory::from_yaml(DIRECTORY).unwrap();
        for (value, count) in [
            ("person", 3),
            ("2.5.6.6", 3),
            ("top", 6),
            ("organizationalPerson", 2),
            ("inetOrgPerson", 1),
        ] {
            let f = Filter::Equality(Ava {
                attribute: Octets::from("objectClass"),
                value: Octets::from(value),
            });
            let candidates = plan(&f, &dir).unwrap();
            assert_eq!(candidates.len(), count, "{value}");
            assert_eq!(
                matches(&dir, UnknownEval::Undefined, &f, candidates.into_iter()).len(),
                count,
                "{value}"
            );
        }
    }
}
