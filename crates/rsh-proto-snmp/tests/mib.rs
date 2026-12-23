//! The MIB reader: the constructs of SMIv1 (RFC 1155, RFC 1215) and SMIv2 (RFC 2578) that
//! name identifiers, its limits, and the importer using it. The modules are invented.

use proptest::prelude::*;
use rsh_proto_snmp::Oid;
use rsh_proto_snmp::import::{NameMap, import_walk_with_names};
use rsh_proto_snmp::mib::{MibLimits, MibReport, parse_mibs};

const BASE: &str = r#"
ILLUSTRATIVE-ROOT-MIB DEFINITIONS ::= BEGIN
IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Integer32, enterprises
        FROM SNMPv2-SMI;

exampleRoot MODULE-IDENTITY
    LAST-UPDATED "202001010000Z"
    ORGANIZATION "none; a string with ::= { 1 2 } and END in it"
    CONTACT-INFO "two
lines -- not a comment"
    DESCRIPTION  "x"
    ::= { enterprises 32473 }

exampleObjects OBJECT IDENTIFIER ::= { exampleRoot 1 }  -- a comment ::= { iso 9 }
END
"#;

const DEVICE: &str = r#"
ILLUSTRATIVE-DEVICE-MIB DEFINITIONS ::= BEGIN
IMPORTS
    OBJECT-TYPE, NOTIFICATION-TYPE FROM SNMPv2-SMI
    exampleObjects, exampleRoot FROM ILLUSTRATIVE-ROOT-MIB;

OBJECT-SAMPLE MACRO ::= BEGIN
    TYPE NOTATION ::= "SYNTAX" type
    VALUE NOTATION ::= value(VALUE OBJECT IDENTIFIER)
END

ExampleState ::= INTEGER { up(1), down(2) }

ExampleEntry ::= SEQUENCE { exampleIndex INTEGER, exampleOid OBJECT IDENTIFIER }

exampleTable OBJECT-TYPE
    SYNTAX      SEQUENCE OF ExampleEntry
    MAX-ACCESS  not-accessible
    STATUS      current
    DESCRIPTION "t"
    ::= { exampleObjects 2 }

exampleEntry OBJECT-TYPE
    SYNTAX      ExampleEntry
    MAX-ACCESS  not-accessible
    STATUS      current
    DESCRIPTION "e"
    INDEX       { exampleIndex }
    ::= { exampleTable 1 }

exampleIndex OBJECT-TYPE
    SYNTAX      Integer32 (1..100)
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "i"
    DEFVAL      { -1 }
    ::= { exampleEntry 1 }

exampleName OBJECT-TYPE
    SYNTAX      OCTET STRING (SIZE (0..32))
    MAX-ACCESS  read-only
    STATUS      current
    DESCRIPTION "n"
    DEFVAL      { ''H }
    ::= { exampleEntry 2 }

exampleAlarm NOTIFICATION-TYPE
    OBJECTS { exampleName }
    STATUS  current
    DESCRIPTION "a"
    ::= { exampleRoot 0 7 }

exampleDeep OBJECT IDENTIFIER ::= { iso org(3) dod(6) 1 4 1 32473 9 }
exampleQualified OBJECT IDENTIFIER ::= { ILLUSTRATIVE-ROOT-MIB.exampleRoot exampleMid(8) 1 }

exampleDown TRAP-TYPE
    ENTERPRISE exampleRoot
    VARIABLES { exampleName }
    DESCRIPTION "v1"
    ::= 3
END
"#;

fn parse(files: &[(&str, &str)]) -> (NameMap, MibReport) {
    parse_mibs(
        files.iter().map(|(l, t)| (*l, t.as_bytes())),
        &MibLimits::default(),
    )
}

fn oid(map: &NameMap, name: &str) -> String {
    map.get(name).map_or("-".into(), Oid::to_string)
}

#[test]
fn definitions_resolve_across_modules_in_any_order() {
    let (map, report) = parse(&[("device", DEVICE), ("root", BASE)]);
    assert_eq!(report.problems, []);
    assert_eq!(
        report.modules,
        ["ILLUSTRATIVE-DEVICE-MIB", "ILLUSTRATIVE-ROOT-MIB"]
    );
    for (name, expected) in [
        ("exampleRoot", "1.3.6.1.4.1.32473"),
        (
            "ILLUSTRATIVE-ROOT-MIB::exampleObjects",
            "1.3.6.1.4.1.32473.1",
        ),
        (
            "ILLUSTRATIVE-DEVICE-MIB::exampleName",
            "1.3.6.1.4.1.32473.1.2.1.2",
        ),
        ("exampleAlarm", "1.3.6.1.4.1.32473.0.7"),
        ("exampleDeep", "1.3.6.1.4.1.32473.9"),
        ("exampleMid", "1.3.6.1.4.1.32473.8"),
        ("exampleQualified", "1.3.6.1.4.1.32473.8.1"),
        // TRAP-TYPE: enterprise.0.n (RFC 3584 §3).
        ("exampleDown", "1.3.6.1.4.1.32473.0.3"),
        ("SNMPv2-SMI::enterprises", "1.3.6.1.4.1"),
    ] {
        assert_eq!(oid(&map, name), expected, "{name}");
    }
    // Members of a SEQUENCE and what is inside strings and comments define nothing.
    assert_eq!(map.get("exampleOid"), None);
    assert_eq!(map.get("value"), None);
}

#[test]
fn what_cannot_be_resolved_is_reported() {
    let text = r#"
ILLUSTRATIVE-BAD-MIB DEFINITIONS ::= BEGIN
loopA OBJECT IDENTIFIER ::= { loopB 1 }
loopB OBJECT IDENTIFIER ::= { loopA 1 }
orphan OBJECT IDENTIFIER ::= { nowhere 1 }
child OBJECT IDENTIFIER ::= { orphan 1 }
huge OBJECT IDENTIFIER ::= { iso 99999999999 }
good OBJECT IDENTIFIER ::= { enterprises 1 }
END
"#;
    let other = "OTHER-MIB DEFINITIONS ::= BEGIN good OBJECT IDENTIFIER ::= { enterprises 2 } END";
    let (map, report) = parse(&[("bad", text), ("other", other)]);
    let messages: Vec<&str> = report.problems.iter().map(|p| p.message.as_str()).collect();
    for expected in [
        "huge: unreadable value",
        "definitions form a cycle",
        "orphan: unknown or ambiguous parent",
        "good: defined differently by several modules",
    ] {
        assert!(
            messages.iter().any(|m| m.contains(expected)),
            "{expected}: {messages:?}"
        );
    }
    assert_eq!(report.resolved, 2);
    assert_eq!(map.get("loopA"), None);
    assert_eq!(map.get("child"), None);
    assert_eq!(oid(&map, "OTHER-MIB::good"), "1.3.6.1.4.1.2");
    assert_eq!(oid(&map, "ILLUSTRATIVE-BAD-MIB::good"), "1.3.6.1.4.1.1");
}

#[test]
fn every_size_is_bounded() {
    let run = |limits: MibLimits, text: &str| parse_mibs([("f", text.as_bytes())], &limits).1;
    let d = MibLimits::default();
    let large = run(
        MibLimits {
            max_file_bytes: 10,
            ..d
        },
        BASE,
    );
    assert!(large.modules.is_empty());
    assert_eq!(large.problems[0].message, "file too large; skipped");
    let few = run(MibLimits { max_tokens: 5, ..d }, BASE);
    assert!(few.problems[0].message.starts_with("too many tokens"));
    let one = run(
        MibLimits {
            max_definitions: 1,
            ..d
        },
        BASE,
    );
    assert_eq!(one.resolved, 1);
    let long = run(MibLimits { max_arcs: 7, ..d }, BASE);
    assert_eq!(long.resolved, 1, "{:?}", long.problems);
    let capped = run(
        MibLimits {
            max_problems: 2,
            ..d
        },
        &format!(
            "M DEFINITIONS ::= BEGIN {} END",
            "a OBJECT IDENTIFIER ::= { nowhere 1 } ".repeat(10)
        ),
    );
    assert_eq!(capped.problems.len(), 2);
    assert_eq!(capped.problems_dropped, 8);
    // Deep chains and unfinished constructs.
    let chain: String = (0..50_000)
        .map(|i| format!("n{} OBJECT IDENTIFIER ::= {{ n{i} 1 }} ", i + 1))
        .collect();
    let deep = run(
        d,
        &format!("M DEFINITIONS ::= BEGIN n0 OBJECT IDENTIFIER ::= {{ iso }} {chain} END"),
    );
    assert!(deep.resolved <= 129);
    let open = "M DEFINITIONS ::= BEGIN ".to_owned() + &"a OBJECT-TYPE ".repeat(20_000);
    assert_eq!(run(d, &open).resolved, 0);
}

#[test]
fn a_textual_walk_imports_through_the_names() {
    let (map, _) = parse(&[("root", BASE), ("device", DEVICE)]);
    let walk = "ILLUSTRATIVE-DEVICE-MIB::exampleName.1 = STRING: eth0\n\
                ILLUSTRATIVE-DEVICE-MIB::exampleIndex.1 = INTEGER: 1\n\
                exampleObjects.5.0 = OID: ILLUSTRATIVE-ROOT-MIB::exampleRoot.3\n";
    let (tree, report) = import_walk_with_names(walk, "invented", &map);
    assert_eq!(report.skipped, []);
    assert_eq!(report.imported, 3);
    let names: Vec<String> = tree.instances.iter().map(|i| i.oid.to_string()).collect();
    assert!(
        names.contains(&"1.3.6.1.4.1.32473.1.2.1.2.1".to_owned()),
        "{names:?}"
    );
}

/// Pieces of MIB text in any order.
fn noise() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::sample::select(vec![
            "M",
            "DEFINITIONS",
            "::=",
            "BEGIN",
            "END",
            "IMPORTS",
            "FROM",
            ";",
            "MACRO",
            "OBJECT",
            "IDENTIFIER",
            "OBJECT-TYPE",
            "TRAP-TYPE",
            "ENTERPRISE",
            "{",
            "}",
            "(",
            ")",
            ".",
            ",",
            "a",
            "b",
            "iso",
            "1",
            "99999999999",
            "\"",
            "'",
            "--",
            "\n",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        prop::collection::vec(any::<u8>(), 0..6),
    ];
    prop::collection::vec(piece, 0..200).prop_map(|v| v.join(&b' '))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn any_bytes_are_read_within_bounds(a in noise(), b in prop::collection::vec(any::<u8>(), 0..2000)) {
        let limits = MibLimits {
            max_tokens: 300,
            max_definitions: 20,
            max_arcs: 8,
            max_problems: 5,
            ..MibLimits::default()
        };
        let mut module = b"M DEFINITIONS ::= BEGIN ".to_vec();
        module.extend_from_slice(&a);
        let (map, report) = parse_mibs([("a", a.as_slice()), ("m", module.as_slice()), ("b", b.as_slice())], &limits);
        prop_assert!(report.resolved <= limits.max_definitions);
        prop_assert!(report.problems.len() <= limits.max_problems);
        // Two names for each definition at most, and the built-in ones.
        prop_assert!(map.len() <= 2 * limits.max_definitions + 40);
    }
}
