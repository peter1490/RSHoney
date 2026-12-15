//! get, get-next, get-bulk and error semantics against the illustrative tree.

mod common;

use common::*;
use rsh_proto_snmp::Value;

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";

#[test]
fn v2c_get_returns_stored_value() {
    let mut h = Harness::new("edge-router");
    let r = response_pdu(&h.ask(&get(1, "public", 7, &[SYS_DESCR])).unwrap());
    assert_eq!(r.request_id, 7);
    assert_eq!(r.error_status, 0);
    assert_eq!(
        r.varbinds[0].value,
        Value::OctetString("Illustrative Router OS 1.2.3 (build 42)".into())
    );
}

#[test]
fn v2c_missing_instance_vs_object() {
    let mut h = Harness::new("edge-router");
    let r = response_pdu(
        &h.ask(&get(
            1,
            "public",
            8,
            &[
                "1.3.6.1.2.1.2.2.1.2.3",   // table hole: noSuchInstance
                "1.3.6.1.2.1.1.1.1",       // wrong instance of a scalar: noSuchInstance
                "1.3.6.1.4.1.99999.1.0",   // unknown subtree: noSuchObject
                "1.3.6.1.2.1.1",           // group, not an object: noSuchObject
                "1.3.6.1.2.1.2.2.1.1.9.9", // declared column, bad index: noSuchInstance
            ],
        ))
        .unwrap(),
    );
    let values: Vec<_> = r.varbinds.iter().map(|v| v.value.clone()).collect();
    assert_eq!(
        values,
        vec![
            Value::NoSuchInstance,
            Value::NoSuchInstance,
            Value::NoSuchObject,
            Value::NoSuchObject,
            Value::NoSuchInstance
        ]
    );
}

#[test]
fn v1_missing_is_no_such_name_with_index_and_echo() {
    let mut h = Harness::new("edge-router");
    let req = get(0, "public", 9, &[SYS_DESCR, "1.3.6.1.2.1.2.2.1.2.3"]);
    let r = response_pdu(&h.ask(&req).unwrap());
    assert_eq!((r.error_status, r.error_index), (2, 2));
    assert_eq!(r.varbinds.len(), 2);
    assert_eq!(
        r.varbinds[0].value,
        Value::Null,
        "v1 errors echo the request varbinds"
    );
}

#[test]
fn get_next_walks_across_the_table_hole() {
    let mut h = Harness::new("edge-router");
    let r = response_pdu(
        &h.ask(&get_next(1, "public", 1, &["1.3.6.1.2.1.2.2.1.2.2"]))
            .unwrap(),
    );
    assert_eq!(names(&r), vec!["1.3.6.1.2.1.2.2.1.2.4"]);
    let r = response_pdu(
        &h.ask(&get_next(1, "public", 2, &["1.3.6.1.2.1.2.2.1.1"]))
            .unwrap(),
    );
    assert_eq!(names(&r), vec!["1.3.6.1.2.1.2.2.1.1.1"]);
}

#[test]
fn end_of_view_v2c_and_v1() {
    let mut h = Harness::new("edge-router");
    let last = "1.3.6.1.6.3.15.1.1.4.0";
    let r = response_pdu(&h.ask(&get_next(1, "public", 3, &[last])).unwrap());
    assert_eq!(names(&r), vec![last]);
    assert_eq!(r.varbinds[0].value, Value::EndOfMibView);
    let r = response_pdu(&h.ask(&get_next(0, "public", 4, &[last])).unwrap());
    assert_eq!((r.error_status, r.error_index), (2, 1));
}

#[test]
fn v1_skips_counter64_on_get_next_and_refuses_get() {
    let mut h = Harness::new("edge-router");
    // After ifName.1 comes ifHCInOctets.1 (Counter64): v1 must skip both HC counters.
    let r = response_pdu(
        &h.ask(&get_next(0, "public", 5, &["1.3.6.1.2.1.31.1.1.1.1.1"]))
            .unwrap(),
    );
    assert_eq!(names(&r), vec!["1.3.6.1.4.1.32473.2.1.0"]);
    let r = response_pdu(
        &h.ask(&get(0, "public", 6, &["1.3.6.1.4.1.32473.2.4.0"]))
            .unwrap(),
    );
    assert_eq!(r.error_status, 2);
    // The printer persona sends them anyway.
    let mut p = Harness::new("printer");
    let r = response_pdu(
        &p.ask_any(&get(0, "public", 6, &["1.3.6.1.4.1.32473.2.4.0"]))
            .unwrap(),
    );
    assert_eq!(r.error_status, 0);
}

#[test]
fn get_bulk_rows_non_repeaters_and_end() {
    let mut h = Harness::new("edge-router");
    let req = get_bulk(
        "public",
        11,
        1,
        3,
        &[
            "1.3.6.1.2.1.1.7",
            "1.3.6.1.2.1.2.2.1.1",
            "1.3.6.1.2.1.2.2.1.2",
        ],
    );
    let r = response_pdu(&h.ask(&req).unwrap());
    assert_eq!(
        names(&r),
        vec![
            "1.3.6.1.2.1.1.7.0",
            "1.3.6.1.2.1.2.2.1.1.1",
            "1.3.6.1.2.1.2.2.1.2.1",
            "1.3.6.1.2.1.2.2.1.1.2",
            "1.3.6.1.2.1.2.2.1.2.2",
            "1.3.6.1.2.1.2.2.1.1.4",
            "1.3.6.1.2.1.2.2.1.2.4",
        ]
    );
    // Near the end: repeaters reach endOfMibView, later rows repeat the last name, and
    // the agent stops after a row where every repeater ended (persona switch).
    let last = "1.3.6.1.6.3.10.2.1.4.0";
    let r = response_pdu(&h.ask(&get_bulk("public", 12, 0, 5, &[last])).unwrap());
    assert_eq!(
        names(&r),
        vec!["1.3.6.1.6.3.15.1.1.4.0", "1.3.6.1.6.3.15.1.1.4.0"]
    );
    assert_eq!(r.varbinds[1].value, rsh_proto_snmp::Value::EndOfMibView);
}

#[test]
fn get_bulk_negative_parameters_follow_persona() {
    let mut h = Harness::new("edge-router");
    let r = response_pdu(
        &h.ask(&get_bulk("public", 13, -3, 2, &["1.3.6.1.2.1.1"]))
            .unwrap(),
    );
    assert_eq!(r.varbinds.len(), 2, "clamped to zero non-repeaters");
    let mut p = Harness::new("printer");
    let r = response_pdu(
        &p.ask_any(&get_bulk("public", 13, -3, 2, &["1.3.6.1.2.1.1"]))
            .unwrap(),
    );
    assert_eq!(r.error_status, 5);
}

#[test]
fn too_big_v2_empty_v1_echo() {
    // A tree whose single value cannot fit in the persona's maximum message size.
    let mut desc = tree();
    desc.instances.push(rsh_proto_snmp::store::InstanceDesc {
        oid: oid("1.3.6.1.4.1.32473.9.1.0"),
        value_type: rsh_proto_snmp::ValueType::OctetString,
        value: Some(rsh_proto_snmp::store::Scalar::Text("x".repeat(1500))),
        hex: None,
        raw: None,
        dynamic: None,
        note: None,
    });
    let mut persona = persona("edge-router");
    persona.safety.amplification.allow_exceed = true;
    let mut h = Harness::with(persona, &desc);
    let r = response_pdu(
        &h.ask(&get(1, "public", 21, &["1.3.6.1.4.1.32473.9.1.0"]))
            .unwrap(),
    );
    assert_eq!((r.error_status, r.error_index), (1, 0));
    assert!(r.varbinds.is_empty());
    let r = response_pdu(
        &h.ask(&get(0, "public", 22, &["1.3.6.1.4.1.32473.9.1.0"]))
            .unwrap(),
    );
    assert_eq!((r.error_status, r.error_index), (1, 0));
    assert_eq!(r.varbinds.len(), 1);
    assert_eq!(r.varbinds[0].value, Value::Null);
}

#[test]
fn bulk_truncates_to_message_size() {
    let mut persona = persona("edge-router");
    persona.safety.amplification.allow_exceed = true;
    persona.limits.max_message_size = 484;
    let mut h = Harness::with(persona, &tree());
    let bytes = h
        .ask(&get_bulk("public", 30, 0, 100, &["1.3.6.1"]))
        .unwrap();
    assert!(bytes.len() <= 484);
    let r = response_pdu(&bytes);
    assert_eq!(r.error_status, 0);
    assert!(!r.varbinds.is_empty() && r.varbinds.len() < 50);
}

#[test]
fn bulk_repetition_truncation_keeps_whole_rows() {
    let mut persona = persona("printer");
    persona.safety.amplification.allow_exceed = true;
    persona.safety.rate.per_source.burst = 1000;
    let mut h = Harness::with(persona, &tree());
    let bytes = h
        .ask(&get_bulk(
            "public",
            31,
            0,
            10,
            &[
                "1.3.6.1.2.1.1.9.1.3",
                "1.3.6.1.2.1.2.2.1.6",
                "1.3.6.1.2.1.1.1",
            ],
        ))
        .unwrap_or_else(|| {
            let out = h.agent.handle_timeout(std::time::Duration::from_secs(10));
            out[0].payload.to_vec()
        });
    let r = response_pdu(&bytes);
    assert!(bytes.len() <= 484);
    assert_eq!(
        r.varbinds.len() % 3,
        0,
        "whole repetitions only: {}",
        r.varbinds.len()
    );
}

#[test]
fn unknown_community_silence_or_error() {
    let mut h = Harness::new("edge-router");
    assert!(h.ask(&get(1, "wrong", 1, &[SYS_DESCR])).is_none());
    assert_eq!(
        h.agent
            .stats()
            .get(rsh_proto_snmp::stats::StatCounter::SnmpInBadCommunityNames),
        1
    );
    let mut p = Harness::new("printer");
    let out = p
        .agent
        .handle_datagram(p.now(), peer(), local(), &get(1, "wrong", 1, &[SYS_DESCR]));
    assert!(out.is_empty(), "printer delays its answers");
    let out = p
        .agent
        .handle_timeout(p.now() + std::time::Duration::from_secs(1));
    let r = response_pdu(&out[0].payload);
    assert_eq!(r.error_status, 5);
}

#[test]
fn community_source_restriction_and_version() {
    let mut h = Harness::new("edge-router");
    assert!(h.ask(&get(1, "mgmt-only", 1, &[SYS_DESCR])).is_none());
    let allowed = "198.51.100.9:5000".parse().unwrap();
    assert!(
        h.ask_from(allowed, &get(1, "mgmt-only", 1, &[SYS_DESCR]))
            .is_some()
    );
    assert!(
        h.ask_from(allowed, &get(0, "mgmt-only", 1, &[SYS_DESCR]))
            .is_none()
    );
}

#[test]
fn views_restrict_reads() {
    // The "system" view only covers the system group.
    let mut persona = persona("edge-router");
    persona.communities[0].read_view = "system".into();
    let mut h = Harness::with(persona, &tree());
    let r = response_pdu(&h.ask(&get(1, "public", 1, &["1.3.6.1.2.1.2.1.0"])).unwrap());
    assert_eq!(r.varbinds[0].value, Value::NoSuchObject);
    let r = response_pdu(
        &h.ask(&get_next(1, "public", 2, &["1.3.6.1.2.1.1.9.1.4.2"]))
            .unwrap(),
    );
    assert_eq!(r.varbinds[0].value, Value::EndOfMibView);
    let r = response_pdu(&h.ask(&get_next(1, "public", 3, &["1.3.6"])).unwrap());
    assert_eq!(names(&r), vec![SYS_DESCR]);
}

#[test]
fn raw_values_replay_verbatim_and_empty_oid_form() {
    let mut h = Harness::new("edge-router");
    let bytes = h
        .ask(&get(1, "public", 1, &["1.3.6.1.4.1.32473.2.3.0"]))
        .unwrap();
    assert!(bytes.ends_with(&[0x02, 0x04, 0x00, 0x00, 0x00, 0x05]));
    let bytes = h
        .ask(&get(1, "public", 2, &["1.3.6.1.4.1.32473.2.5.0"]))
        .unwrap();
    assert!(
        bytes.ends_with(&[0x06, 0x00]),
        "edge-router: zero-length identifier"
    );
    let mut p = Harness::new("printer");
    let out = p.agent.handle_datagram(
        p.now(),
        peer(),
        local(),
        &get(1, "public", 2, &["1.3.6.1.4.1.32473.2.5.0"]),
    );
    assert!(out.is_empty());
    let out = p
        .agent
        .handle_timeout(p.now() + std::time::Duration::from_secs(1));
    assert!(
        out[0].payload.ends_with(&[0x06, 0x01, 0x00]),
        "printer: 0.0 form"
    );
}

#[test]
fn malformed_requests_are_silent_or_gen_err() {
    let mut h = Harness::new("edge-router");
    let mut req = get(1, "public", 77, &[SYS_DESCR]);
    // Corrupt the varbind OID tag.
    let pos = req
        .windows(3)
        .position(|w| w == [0x06, 0x08, 0x2B])
        .unwrap();
    req[pos] = 0x07;
    assert!(h.ask(&req).is_none());
    let mut p = Harness::new("printer");
    p.agent.handle_datagram(p.now(), peer(), local(), &req);
    let out = p
        .agent
        .handle_timeout(p.now() + std::time::Duration::from_secs(1));
    let r = response_pdu(&out[0].payload);
    assert_eq!((r.request_id, r.error_status), (77, 5));
}

#[test]
fn indefinite_length_is_always_rejected() {
    let mut p = Harness::new("printer");
    let mut req = get(1, "public", 1, &[SYS_DESCR]);
    req[1] = 0x80;
    p.agent.handle_datagram(p.now(), peer(), local(), &req);
    assert!(
        p.agent
            .handle_timeout(p.now() + std::time::Duration::from_secs(1))
            .is_empty()
    );
}
