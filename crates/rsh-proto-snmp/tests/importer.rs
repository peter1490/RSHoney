//! Walk importer: a walk served by the agent, rendered as walk-tool text and imported
//! again, is served identically; flags for what text cannot preserve.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_proto_snmp::import::{
    NameMap, import_walk, import_walk_with_names, render_value, render_walk,
};
use rsh_proto_snmp::store::Scalar;
use rsh_proto_snmp::{ObjectStore, Oid, TreeDescriptor, Value, ValueType};

/// Walks the agent with get-next from `1.3.6.1`: (name, value, raw value element).
fn walk(hs: &mut Harness) -> Vec<(Oid, Value, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cur = "1.3.6.1".to_string();
    for rid in 1..10_000 {
        let resp = hs
            .ask(&get_next(1, "public", rid, &[&cur]))
            .expect("response");
        let p = response_pdu(&resp);
        let vb = p.varbinds.into_iter().next().expect("varbind");
        if vb.value == Value::EndOfMibView {
            break;
        }
        cur = vb.name.to_string();
        out.push((vb.name, vb.value, vb.value_raw.to_vec()));
    }
    out
}

fn as_text(w: &[(Oid, Value, Vec<u8>)]) -> String {
    let mut s: String = w
        .iter()
        .map(|(o, v, _)| format!(".{o} = {}\n", render_value(v)))
        .collect();
    s.push_str(".1.3.6.1.6.3.15.1.1.4.0 = No more variables left in this MIB View (It is past the end of the MIB tree)\n");
    s
}

#[test]
fn served_walk_round_trips_through_text() {
    let mut a = Harness::new("edge-router");
    let w1 = walk(&mut a);
    assert!(w1.len() > 50, "{}", w1.len());
    let text = as_text(&w1);
    let (desc, report) = import_walk(&text, "round-trip test");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(report.out_of_order.is_empty() && report.duplicates.is_empty());
    assert_eq!(report.imported, w1.len());
    assert!(report.end_marker.is_some());
    // Only the zero-length OID needed an assumption.
    let flagged: Vec<String> = report.flagged.iter().map(|(o, _)| o.to_string()).collect();
    assert_eq!(flagged, vec!["1.3.6.1.4.1.32473.2.5.0"]);

    // The descriptor survives its own serialised form.
    let yaml = serde_yaml_ng::to_string(&desc).unwrap();
    let desc = TreeDescriptor::from_yaml(&yaml).unwrap();

    let mut b = Harness::with(persona("edge-router"), &desc);
    let w2 = walk(&mut b);
    assert_eq!(w1.len(), w2.len());
    let mut differing = Vec::new();
    for ((n1, v1, r1), (n2, v2, r2)) in w1.iter().zip(&w2) {
        assert_eq!(n1, n2);
        assert_eq!(v1, v2, "{n1}");
        if r1 != r2 {
            differing.push(n1.to_string());
        }
    }
    // Text cannot carry the raw non-minimal INTEGER replayed by the original tree.
    assert_eq!(differing, vec!["1.3.6.1.4.1.32473.2.3.0"]);
}

#[test]
fn render_walk_is_idempotent_for_static_instances() {
    let t = tree();
    let text = render_walk(&t);
    let (d, r) = import_walk(&text, "render");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    assert_eq!(render_walk(&d), text);
    // Dynamic instances have no static value to render.
    let statics = t.instances.iter().filter(|i| i.dynamic.is_none()).count();
    assert_eq!(r.imported, statics);
}

#[test]
fn illustrative_walk_parsing_and_flags() {
    let text = fixture("illustrative-walk.txt");
    let (d, r) = import_walk(&text, "illustrative-walk.txt");
    assert_eq!(r.records, 31, "{r:#?}");
    assert_eq!(r.imported, 27, "{r:#?}");
    // Two comment lines before the first record, a textual identifier, an unknown type.
    assert_eq!(r.skipped.len(), 4, "{:?}", r.skipped);
    assert!(
        r.skipped
            .iter()
            .any(|(_, why)| why.contains("not a numeric identifier"))
    );
    assert!(
        r.skipped
            .iter()
            .any(|(_, why)| why.contains("Unknown-Type"))
    );
    assert_eq!(r.duplicates, vec![oid("1.3.6.1.2.1.10.7.2.1.19.1")]);
    assert_eq!(r.out_of_order, vec![oid("1.3.6.1.2.1.10.7.2.1.18.1")]);
    assert!(
        r.end_marker
            .as_deref()
            .unwrap()
            .starts_with("No more variables")
    );
    let mut flagged: Vec<String> = r.flagged.iter().map(|(o, _)| o.to_string()).collect();
    flagged.dedup();
    assert_eq!(
        flagged,
        vec![
            "1.3.6.1.2.1.1.1.0",        // escaped quotes
            "1.3.6.1.2.1.2.2.1.6.1",    // PhysAddress display hint
            "1.3.6.1.2.1.2.2.1.7.1",    // enumeration label
            "1.3.6.1.2.1.2.2.1.13.1",   // Wrong Type annotation
            "1.3.6.1.2.1.25.2.3.1.4.1", // units
            "1.3.6.1.2.1.99.1.1.1.4.1", // BITS labels
            "1.3.6.1.4.1.32473.7.1.0",  // Opaque float rendering
        ]
    );
    let inst = |o: &str| d.instances.iter().find(|i| i.oid.to_string() == o).unwrap();
    assert_eq!(
        inst("1.3.6.1.2.1.1.3.0").value,
        Some(Scalar::Text("8640000".into()))
    );
    assert_eq!(
        inst("1.3.6.1.2.1.1.6.0").value,
        Some(Scalar::Text("line one\nline two".into()))
    );
    assert_eq!(
        inst("1.3.6.1.2.1.2.2.1.13.1").value_type,
        ValueType::Gauge32
    );
    assert_eq!(
        inst("1.3.6.1.2.1.17.1.1.0").hex.as_deref(),
        Some("00112233445566778899aabbccddeeff102030")
    );
    assert_eq!(
        inst("1.3.6.1.2.1.99.1.1.1.4.1").hex.as_deref(),
        Some("8040")
    );
    assert_eq!(
        inst("1.3.6.1.4.1.32473.7.3.0").hex.as_deref(),
        Some("c0000208")
    );
    assert_eq!(
        inst("1.3.6.1.2.1.92.1.1.1.0").value_type,
        ValueType::Uinteger32
    );

    // The imported tree loads and serves, in identifier order despite the input order.
    let p = persona("edge-router");
    let (store, _) = ObjectStore::from_descriptor(&d, &p.encoding.values).unwrap();
    assert_eq!(store.len(), 27);
    let mut hs = Harness::with(p, &d);
    let resp = hs
        .ask(&get_next(1, "public", 1, &["1.3.6.1.2.1.10.7.2.1.18"]))
        .unwrap();
    assert_eq!(
        names(&response_pdu(&resp)),
        vec!["1.3.6.1.2.1.10.7.2.1.18.1"]
    );
    let resp = hs
        .ask(&get(1, "public", 2, &["1.3.6.1.4.1.32473.7.3.0"]))
        .unwrap();
    assert_eq!(
        response_pdu(&resp).varbinds[0].value,
        Value::IpAddress(bytes::Bytes::from_static(&[192, 0, 2, 8]))
    );
}

#[test]
fn textual_identifiers_resolve_through_the_name_map() {
    let (names, bad) = NameMap::parse(
        "# from snmptranslate -Tz\n\"mib-2\"\t\t\"1.3.6.1.2.1\"\n\"ifDescr\"\t\"1.3.6.1.2.1.2.2.1.2\"\n\"broken\"\n\"x\"\t\"y\"\n",
    );
    assert_eq!((names.len(), bad), (2, vec![4, 5]));
    for (text, want) in [
        ("IF-MIB::ifDescr.1", "1.3.6.1.2.1.2.2.1.2.1"),
        ("ifDescr[1][7]", "1.3.6.1.2.1.2.2.1.2.1.7"),
        ("mib-2.99.\"ab\"", "1.3.6.1.2.1.99.2.97.98"),
        // A full path (`-Of`): the last name decides.
        ("iso.org.dod.ifDescr.3", "1.3.6.1.2.1.2.2.1.2.3"),
        // The roots of the registration tree need no entry.
        ("iso.3.6", "1.3.6"),
        ("ccitt.0", "0.0"),
        ("joint-iso-ccitt.5", "2.5"),
    ] {
        assert_eq!(
            names.resolve(text).expect(text).0.to_string(),
            want,
            "{text}"
        );
    }
    for text in ["nosuch.1", "1.2.x", "ifDescr.1.nosuch", "[1]"] {
        assert!(names.resolve(text).is_err(), "{text}");
    }
    // Without MIBs net-snmp writes `iso.3.6…`, which needs no map at all.
    let text =
        "iso.3.6.1.2.1.1.2.0 = OID: iso.3.6.1.4.1.32473.1\niso.3.6.1.2.1.1.7.0 = INTEGER: 6\n";
    let (d, r) = import_walk(text, "bare");
    assert_eq!((r.imported, r.skipped.len()), (2, 0), "{r:?}");
    assert_eq!(d.instances[0].oid, oid("1.3.6.1.2.1.1.2.0"));
    assert_eq!(
        d.instances[0].value,
        Some(Scalar::Text("1.3.6.1.4.1.32473.1".into()))
    );
    // net-snmp writes a zero-length OID as `.0` with -On and as `ccitt` with MIBs loaded.
    for body in [".0", "ccitt"] {
        let text = format!(".1.3.6.1.2.1.1.2.0 = OID: {body}\n");
        let (d, r) = import_walk_with_names(&text, "zero", &names);
        assert_eq!(
            d.instances[0].value,
            Some(Scalar::Text(String::new())),
            "{body}: {r:?}"
        );
        assert_eq!(r.flagged.len(), 1, "{body}");
    }
}

/// Pieces that walk and name-map lines are made of.
fn line_noise() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        "[ -~]{0,12}",
        "[0-9]{1,30}",
        Just("::".to_owned()),
        Just(".".to_owned()),
        Just("[".to_owned()),
        Just("]".to_owned()),
        Just("\"".to_owned()),
        Just("\\".to_owned()),
        Just(" = ".to_owned()),
        Just("STRING: ".to_owned()),
        Just("Hex-STRING: ".to_owned()),
        Just("OID: ".to_owned()),
        Just("INTEGER: ".to_owned()),
        Just("Timeticks: (".to_owned()),
        Just("mib-2".to_owned()),
        Just("é€\u{1f600}".to_owned()),
        Just("\n".to_owned()),
    ];
    prop::collection::vec(piece, 0..60).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn hostile_text_never_panics_the_name_map_or_the_importer(table in line_noise(), walk in line_noise()) {
        let (mut names, bad) = NameMap::parse(&table);
        prop_assert!(bad.len() <= table.lines().count());
        names.insert("mib-2", oid("1.3.6.1.2.1"));
        for line in walk.lines() {
            if let Ok((o, _)) = names.resolve(line) {
                prop_assert!(o.arcs().len() <= 128 || line.len() > 128);
            }
        }
        let (d, r) = import_walk_with_names(&walk, "noise", &names);
        prop_assert_eq!(d.instances.len(), r.imported);
    }
}
