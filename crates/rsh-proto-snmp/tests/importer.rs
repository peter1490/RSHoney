//! Walk importer: a walk served by the agent, rendered as walk-tool text and imported
//! again, is served identically; flags for what text cannot preserve.

mod common;

use common::*;
use rsh_proto_snmp::import::{import_walk, render_value, render_walk};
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
