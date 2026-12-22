//! Filter parsing and evaluation tables over the illustrative directory: every filter form,
//! three-valued logic, matching rules as data, constructed attributes, and bounded work.

mod common;

use std::collections::BTreeSet;
use std::time::SystemTime;

use common::*;
use rsh_proto_ldap::eval::{EntryView, Evaluator, MatchingPolicy, Tri};
use rsh_proto_ldap::filter::FilterLimits;
use rsh_proto_ldap::{DirectoryStore, Filter, MemDirectory};

fn matching(dir: &MemDirectory, policy: &MatchingPolicy, f: &str) -> BTreeSet<String> {
    let filter = Filter::parse_str(f).unwrap_or_else(|e| panic!("{f}: {e}"));
    let none = |_: &str| false;
    let ev = Evaluator::new(dir, policy, &none, SystemTime::now(), 1_000_000);
    let mut ids = Vec::new();
    for nc in dir.naming_contexts() {
        if let Some(r) = dir.lookup(nc) {
            dir.subtree(r, &mut ids);
        }
    }
    ids.into_iter()
        .filter_map(|id| {
            let e = dir.entry(id)?;
            match ev.eval(
                &filter,
                EntryView {
                    entry: e,
                    id: Some(id),
                },
            ) {
                Ok(Tri::True) => Some(
                    e.get("uid")
                        .and_then(|a| a.values.first())
                        .map(|v| String::from_utf8_lossy(&v.bytes).into_owned())
                        .unwrap_or_else(|| e.dn.to_string()),
                ),
                Ok(_) => None,
                Err(_) => panic!("work exhausted on {f}"),
            }
        })
        .collect()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn evaluation_table() {
    let dir = directory();
    let p = persona("alpha");
    let m = &p.matching;
    let people = [
        "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
    ];
    let table: Vec<(&str, BTreeSet<String>)> = vec![
        ("(uid=alice)", set(&["alice"])),
        ("(UID=ALICE)", set(&["alice"])),
        ("(uid=  alice )", set(&["alice"])),
        ("(cn=A*e*ple)", set(&["alice"])),
        (
            "(&(objectClass=person)(cn=*example))",
            set(&people[..8]).union(&set(&["judy"])).cloned().collect(),
        ),
        ("(accountFlags:1.3.6.1.4.1.55555.1.1:=2)", set(&["bob"])),
        ("(accountFlags:bitOr:=4194306)", set(&["bob", "heidi"])),
        (
            "(memberOf:1.3.6.1.4.1.55555.1.3:=cn=operators,ou=groups,dc=corp,dc=example)",
            set(&["alice", "grace", "cn=admins,ou=groups,dc=corp,dc=example"]),
        ),
        (
            "(employeeNumber>=1005)",
            set(&["erin", "frank", "grace", "heidi", "ivan", "judy"]),
        ),
        ("(employeeNumber<=1002)", set(&["alice", "bob"])),
        (
            "(&(objectClass=person)(!(accountState=*)))",
            set(&["alice", "bob", "heidi", "svc-backup", "ivan", "judy"]),
        ),
        ("(cn~=alice example)", set(&["alice"])),
        ("(cn:caseExactMatch:=Alice Example)", set(&["alice"])),
        ("(cn:caseExactMatch:=alice example)", set(&[])),
        (
            "(:dn:2.5.13.2:=services)",
            set(&["svc-backup", "ou=services,dc=corp,dc=example"]),
        ),
        (
            "(ou:dn:=groups)",
            set(&[
                "ou=groups,dc=corp,dc=example",
                "cn=admins,ou=groups,dc=corp,dc=example",
                "cn=operators,ou=groups,dc=corp,dc=example",
                "cn=staff,ou=groups,dc=corp,dc=example",
            ]),
        ),
        ("(noSuchType=x)", set(&[])),
        ("(!(noSuchType=x))", set(&[])),
        ("(|(noSuchType=x)(uid=bob))", set(&["bob"])),
        ("(&(noSuchType=x)(uid=bob))", set(&[])),
        ("(cn:9.9.9:=x)", set(&[])),
        ("(!(cn:9.9.9:=x))", set(&[])),
        ("(employeeNumber=notanumber)", set(&[])),
        (
            "(memberOf=cn=ADMINS, ou=groups,dc=corp,dc=example)",
            set(&["alice"]),
        ),
        (
            "(entryDN=uid=judy,ou=people,dc=corp,dc=example)",
            set(&["judy"]),
        ),
        (
            "(hasChildren=TRUE)",
            set(&[
                "dc=corp,dc=example",
                "ou=people,dc=corp,dc=example",
                "ou=groups,dc=corp,dc=example",
                "ou=services,dc=corp,dc=example",
            ]),
        ),
        ("(cn=ivan \\c3\\89xample)", set(&["ivan"])),
        ("(&)", {
            let mut all = set(&people);
            all.extend(set(&[
                "svc-backup",
                "dc=corp,dc=example",
                "ou=people,dc=corp,dc=example",
                "ou=groups,dc=corp,dc=example",
                "ou=services,dc=corp,dc=example",
                "cn=admins,ou=groups,dc=corp,dc=example",
                "cn=operators,ou=groups,dc=corp,dc=example",
                "cn=staff,ou=groups,dc=corp,dc=example",
            ]));
            all
        }),
        ("(|)", set(&[])),
    ];
    for (f, want) in table {
        assert_eq!(matching(&dir, m, f), want, "{f}");
    }
    // beta evaluates unknown attributes as False, so negation matches.
    let b = persona("beta");
    assert_eq!(
        matching(&dir, &b.matching, "(&(uid=bob)(!(noSuchType=x)))"),
        set(&["bob"])
    );
    // beta has no approximate matching and no implicit objectClass presence.
    assert_eq!(matching(&dir, &b.matching, "(cn~=alice example)"), set(&[]));
}

#[test]
fn work_is_bounded() {
    let dir = directory();
    let p = persona("alpha");
    let none = |_: &str| false;
    let mut big = String::from("(|");
    for i in 0..500 {
        big.push_str(&format!("(cn=nomatch{i})"));
    }
    big.push(')');
    let f = Filter::parse_str(&big).unwrap();
    let ev = Evaluator::new(dir.as_ref(), &p.matching, &none, SystemTime::now(), 2_000);
    let mut exhausted = false;
    for id in 0..dir.len() as u32 {
        if let Some(e) = dir.entry(id)
            && ev
                .eval(
                    &f,
                    EntryView {
                        entry: e,
                        id: Some(id),
                    },
                )
                .is_err()
        {
            exhausted = true;
            break;
        }
    }
    assert!(exhausted);
    assert!(ev.steps() <= 2_100);
}

#[test]
fn parsing_is_bounded_and_round_trips() {
    // Deep nesting is refused without recursion blow-up.
    let deep = "(!".repeat(100_000) + "(a=b)" + &")".repeat(100_000);
    assert!(
        Filter::parse(
            &deep,
            FilterLimits {
                max_items: 1_000_000,
                max_depth: 64
            }
        )
        .is_err()
    );
    let wide = format!("(|{})", "(a=b)".repeat(5_000));
    assert!(
        Filter::parse(
            &wide,
            FilterLimits {
                max_items: 1_000,
                max_depth: 64
            }
        )
        .is_err()
    );
    for s in [
        "(cn=*)",
        "(cn=a\\2a\\28\\29\\5c\\00)",
        "(&(|(a=1)(b>=2))(!(c<=3))(d~=4))",
        "(cn=*a*b*)",
        "(cn=x*)",
        "(cn=*x)",
        "(cn:dn:1.2.3:=v)",
        "(:1.2.3:=v)",
        "(cn:=v)",
        "(o=caf\\c3\\a9)",
    ] {
        let f = Filter::parse_str(s).unwrap();
        assert_eq!(Filter::parse_str(&f.to_string()).unwrap(), f, "{s}");
    }
}

/// What an entry costs grows with the filter's own octets, wherever they are.
#[test]
fn the_budget_sees_every_part_of_a_filter() {
    let dir = directory();
    let p = persona("alpha");
    let none = |_: &str| false;
    let id = dir.lookup(ALICE).expect("alice");
    let entry = dir.entry(id).expect("alice");
    let long = "a".repeat(100_000);
    for f in [
        format!("({long}=x)"),
        format!("({long}=*)"),
        format!("({long}>=x)"),
        format!("({long}=x*)"),
        format!("(cn={long})"),
        format!("(cn<={long})"),
        format!("(cn=*{long}*)"),
        format!("(objectClass={long})"),
        format!("(member={long})"),
        format!("(member:inChain:={long})"),
        format!("(cn:{long}:=x)"),
        format!("(accountFlags:bitAnd:={long})"),
        format!("(accountFlags>={long})"),
        format!("(ou:dn:={long})"),
    ] {
        let filter = Filter::parse_str(&f).expect("filter");
        let ev = Evaluator::new(&*dir, &p.matching, &none, SystemTime::now(), 1_000_000);
        let view = EntryView {
            entry,
            id: Some(id),
        };
        assert!(ev.eval(&filter, view).is_ok());
        let shown: String = f.chars().filter(|c| *c != 'a').collect();
        assert!(ev.steps() >= 390, "{shown}: {} steps", ev.steps());
    }
    // And with the octets of the values compared.
    let mut long_name = entry.clone();
    let cn = long_name.get_mut("cn").expect("cn");
    cn.values = vec![rsh_proto_ldap::store::Value {
        bytes: long.into_bytes().into(),
        token: None,
    }];
    let filter = Filter::parse_str("(cn=x)").expect("filter");
    let ev = Evaluator::new(&*dir, &p.matching, &none, SystemTime::now(), 1_000_000);
    let view = EntryView {
        entry: &long_name,
        id: None,
    };
    assert_eq!(ev.eval(&filter, view), Ok(Tri::False));
    assert!(ev.steps() >= 390, "{} steps", ev.steps());
}

/// Where options make attribute variants, each item of a filter is compared with the
/// entry's attribute names: that work is charged.
#[test]
fn comparing_variant_names_is_charged() {
    use rsh_proto_ldap::eval::AttributeOptions;

    let dir = directory();
    let mut policy = persona("alpha").matching.clone();
    policy.attribute_options = AttributeOptions::Distinct;
    let none = |_: &str| false;
    let mut wide = dir
        .entry(dir.lookup(ALICE).expect("alice"))
        .expect("alice")
        .clone();
    for i in 0..300 {
        wide.attributes.push(rsh_proto_ldap::store::Attribute {
            name: format!("x-attr{i}").into(),
            key: format!("x-attr{i}").into(),
            values: Vec::new(),
        });
    }
    let items: String = (0..200).map(|_| "(cn;lang-fr=x)").collect();
    let filter = Filter::parse_str(&format!("(|{items})")).expect("filter");
    let view = EntryView {
        entry: &wide,
        id: None,
    };
    let ev = Evaluator::new(&*dir, &policy, &none, SystemTime::now(), 1_000_000);
    assert_eq!(ev.eval(&filter, view), Ok(Tri::False));
    assert!(ev.steps() >= 200 * 300, "{} steps", ev.steps());
    let ev = Evaluator::new(&*dir, &policy, &none, SystemTime::now(), 5_000);
    assert!(ev.eval(&filter, view).is_err());
}
