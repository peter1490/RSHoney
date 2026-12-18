//! Two personas, same tree, same requests: byte-exact, hand-computed responses show that
//! every encoding choice comes from the persona.

mod common;

use common::*;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).unwrap()
}

/// v2c GET public, request id 1: sysServices.0 with a non-minimal name length (06 81 08)
/// and ifSpeed.2 (Gauge32 4294967295).
const GET_REQ: &str = "30 37 02 01 01 04 06 70 75 62 6c 69 63
    a0 2a 02 01 01 02 01 00 02 01 00
    30 1f
      30 0d 06 81 08 2b 06 01 02 01 01 07 00 05 00
      30 0e 06 0a 2b 06 01 02 01 02 02 01 05 02 05 00";

#[test]
fn get_response_edge_router() {
    // Minimal everywhere; names re-encoded (06 08); Gauge32 with its sign octet.
    let want = h("30 3c 02 01 01 04 06 70 75 62 6c 69 63
        a2 2f 02 01 01 02 01 00 02 01 00
        30 24
          30 0d 06 08 2b 06 01 02 01 01 07 00 02 01 06
          30 13 06 0a 2b 06 01 02 01 02 02 01 05 02 42 05 00 ff ff ff ff");
    let mut hs = Harness::new("edge-router");
    assert_eq!(hs.ask(&h(GET_REQ)).expect("response"), want);
}

#[test]
fn get_response_printer() {
    // Request id padded to 4 octets; varbind list length always long form (30 81 27);
    // names echoed raw (06 81 08); INTEGER padded to 4 octets; Gauge32 without sign octet.
    let want = h("30 43 02 01 01 04 06 70 75 62 6c 69 63
        a2 36 02 04 00 00 00 01 02 01 00 02 01 00
        30 81 27
          30 11 06 81 08 2b 06 01 02 01 01 07 00 02 04 00 00 00 06
          30 12 06 0a 2b 06 01 02 01 02 02 01 05 02 42 04 ff ff ff ff");
    let mut hs = Harness::new("printer");
    assert_eq!(hs.ask_any(&h(GET_REQ)).expect("response"), want);
}

/// v2c GET-NEXT public, request id 2, from the last instance of the tree.
const END_REQ: &str = "30 28 02 01 01 04 06 70 75 62 6c 69 63
    a1 1b 02 01 02 02 01 00 02 01 00
    30 10 30 0e 06 0a 2b 06 01 06 03 0f 01 01 04 00 05 00";

#[test]
fn end_of_mib_view_both_personas() {
    let mut a = Harness::new("edge-router");
    assert_eq!(
        a.ask(&h(END_REQ)).unwrap(),
        h("30 28 02 01 01 04 06 70 75 62 6c 69 63
           a2 1b 02 01 02 02 01 00 02 01 00
           30 10 30 0e 06 0a 2b 06 01 06 03 0f 01 01 04 00 82 00")
    );
    let mut b = Harness::new("printer");
    assert_eq!(
        b.ask_any(&h(END_REQ)).unwrap(),
        h("30 2c 02 01 01 04 06 70 75 62 6c 69 63
           a2 1f 02 04 00 00 00 02 02 01 00 02 01 00
           30 81 10 30 0e 06 0a 2b 06 01 06 03 0f 01 01 04 00 82 00")
    );
}

#[test]
fn unknown_community_differs() {
    let req = get(1, "guess", 3, &["1.3.6.1.2.1.1.7.0"]);
    // Edge router: silence. Printer: genErr(5) echoing the varbinds.
    assert!(Harness::new("edge-router").ask_any(&req).is_none());
    let want = h("30 29 02 01 01 04 05 67 75 65 73 73
        a2 1d 02 04 00 00 00 03 02 01 05 02 01 00
        30 81 0e 30 0c 06 08 2b 06 01 02 01 01 07 00 05 00");
    assert_eq!(Harness::new("printer").ask_any(&req).unwrap(), want);
}

#[test]
fn response_timing_comes_from_persona() {
    // Edge router answers immediately; the printer schedules within 2–4 ms plus 150 µs per
    // varbind.
    let req = get(1, "public", 4, &["1.3.6.1.2.1.1.7.0"]);
    let mut a = Harness::new("edge-router");
    assert!(a.ask(&req).is_some());
    let mut b = Harness::new("printer");
    let t0 = b.now();
    assert!(b.ask(&req).is_none());
    let due = b.agent.poll_timeout().expect("pending response");
    let d = due - t0;
    assert!(d >= std::time::Duration::from_micros(2150), "{d:?}");
    assert!(d <= std::time::Duration::from_micros(4150), "{d:?}");
    assert!(
        b.agent
            .handle_timeout(due - std::time::Duration::from_micros(1))
            .is_empty()
    );
    assert_eq!(b.agent.handle_timeout(due).len(), 1);
}

#[test]
fn personas_are_strict_and_validated() {
    use rsh_proto_snmp::SnmpPersona;
    let base = fixture("illustrative-edge-router.persona.yaml");
    // Both fixtures validate; the edge router has no warnings.
    assert_eq!(
        persona("edge-router").validate().unwrap(),
        Vec::<String>::new()
    );
    persona("printer").validate().unwrap();
    // Unknown fields are rejected (strict deserialisation).
    let typo = base.replacen("max_message_size: 1472", "max_mesage_size: 1472", 1);
    assert!(SnmpPersona::from_yaml(&typo).is_err());
    // Cross-references are checked by validate().
    let bad = |from: &str, to: &str| {
        let text = base.replacen(from, to, 1);
        assert_ne!(text, base, "pattern {from:?} not found");
        // from_yaml runs validate() itself.
        let r = SnmpPersona::from_yaml(&text).and_then(|p| p.validate());
        assert!(r.is_err(), "{to:?} should be invalid");
    };
    bad("read_view: all", "read_view: nowhere");
    bad("seed_fact: serial", "seed_fact: no_such_fact");
    bad("max_factor: 3.0", "max_factor: 0.0");
    bad(
        "auth: { protocol: hmac-sha1, key: { password: \"monitor-pass-1\" } }",
        "auth: null",
    );
    let p = persona("edge-router");
    let mut q = p.clone();
    q.limits.max_message_size = 100;
    assert!(q.validate().is_err());
    let mut q = p.clone();
    q.safety.amplification.allow_exceed = true;
    assert!(!q.validate().unwrap().is_empty(), "allow_exceed warns");
}

#[test]
fn amplification_review_lists_instances_over_the_cap() {
    use rsh_proto_snmp::persona::AmplificationDesc;
    let mut a = Harness::new("edge-router");
    assert!(
        a.agent.amplification_report(10).is_empty(),
        "every instance fits 512 octets"
    );
    let mut p = persona("edge-router");
    p.safety.amplification = AmplificationDesc {
        max_factor: 1.0,
        allowance_bytes: 0,
        allow_exceed: false,
    };
    let mut b = Harness::with(p, &tree());
    let findings = b.agent.amplification_report(5);
    assert_eq!(findings.len(), 5);
    for f in &findings {
        assert!(f.response_bytes > f.cap_bytes, "{f:?}");
        assert_eq!(f.cap_bytes, f.request_bytes);
    }
    assert!(
        findings
            .iter()
            .any(|f| f.oid.to_string() == "1.3.6.1.2.1.1.1.0")
    );
}
