//! Set handling: per-source overlays never touch the shared tree, are bounded, expire, and
//! every refusal uses the persona's error codes.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_proto_snmp::{SnmpEvent, Value};

const SYS_CONTACT: &str = "1.3.6.1.2.1.1.4.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const SYS_LOCATION: &str = "1.3.6.1.2.1.1.6.0";

fn src(n: u8) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, n], 40_000))
}

fn text(s: &str) -> Value {
    Value::OctetString(Bytes::copy_from_slice(s.as_bytes()))
}

fn set_from(
    hs: &mut Harness,
    from: SocketAddr,
    version: i64,
    community: &str,
    vbs: &[(&str, Value)],
) -> (i32, i32) {
    let vbs: Vec<_> = vbs.iter().map(|(o, v)| (oid(o), v.clone())).collect();
    let resp = hs
        .ask_from(from, &set(version, community, 9, &vbs))
        .expect("set response");
    let p = response_pdu(&resp);
    assert_eq!(p.request_id, 9);
    assert_eq!(p.varbinds.len(), vbs.len(), "varbinds echoed");
    (p.error_status, p.error_index)
}

fn read_from(hs: &mut Harness, from: SocketAddr, o: &str) -> Value {
    let resp = hs
        .ask_from(from, &get(1, "public", 1, &[o]))
        .expect("get response");
    response_pdu(&resp).varbinds[0].value.clone()
}

#[test]
fn overlay_is_per_source_and_never_shared() {
    let mut hs = Harness::new("edge-router");
    let (a, b) = (src(1), src(2));
    assert_eq!(
        set_from(
            &mut hs,
            a,
            1,
            "private",
            &[(SYS_CONTACT, text("attacker@example.net"))]
        ),
        (0, 0)
    );
    assert_eq!(
        read_from(&mut hs, a, SYS_CONTACT),
        text("attacker@example.net")
    );
    assert_eq!(read_from(&mut hs, b, SYS_CONTACT), text("noc@corp.example"));
    // The read-only community of the same source sees the source's overlay too.
    assert_eq!(hs.agent.overlay_sources(), 1);
    // Set events carry the attempt and its outcome.
    let sets: Vec<_> = hs
        .obs
        .take()
        .into_iter()
        .filter_map(|e| match e {
            SnmpEvent::Set(s) => Some(*s),
            _ => None,
        })
        .collect();
    assert_eq!(sets.len(), 1);
    assert!(sets[0].accepted);
    assert_eq!(sets[0].peer, a);
    assert_eq!(sets[0].varbinds[0].oid, oid(SYS_CONTACT));
}

#[test]
fn refusals_use_persona_codes() {
    let mut hs = Harness::new("edge-router");
    let a = src(1);
    // Read-only community: denied (v2 noAccess 6, v1 noSuchName 2).
    assert_eq!(
        set_from(&mut hs, a, 1, "public", &[(SYS_CONTACT, text("x"))]),
        (6, 1)
    );
    assert_eq!(
        set_from(&mut hs, a, 0, "public", &[(SYS_CONTACT, text("x"))]),
        (2, 1)
    );
    // In the write view but not writable: notWritable (17).
    assert_eq!(
        set_from(
            &mut hs,
            a,
            1,
            "private",
            &[("1.3.6.1.2.1.1.1.0", text("x"))]
        ),
        (17, 1)
    );
    // Outside the write view: noAccess.
    assert_eq!(
        set_from(
            &mut hs,
            a,
            1,
            "private",
            &[("1.3.6.1.2.1.2.2.1.2.1", text("x"))]
        ),
        (6, 1)
    );
    // No such instance: noCreation (11).
    assert_eq!(
        set_from(
            &mut hs,
            a,
            1,
            "private",
            &[("1.3.6.1.2.1.1.4.1", text("x"))]
        ),
        (11, 1)
    );
    // Wrong type: wrongType (7); v1 badValue (3).
    assert_eq!(
        set_from(
            &mut hs,
            a,
            1,
            "private",
            &[(SYS_CONTACT, Value::Integer(1))]
        ),
        (7, 1)
    );
    assert_eq!(
        set_from(
            &mut hs,
            a,
            0,
            "private",
            &[(SYS_CONTACT, Value::Integer(1))]
        ),
        (3, 1)
    );
    // Too long: wrongLength (8).
    let long = "x".repeat(300);
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_CONTACT, text(&long))]),
        (8, 1)
    );
    // Nothing was stored.
    assert_eq!(hs.agent.overlay_sources(), 0);
}

#[test]
fn multi_varbind_set_is_all_or_nothing() {
    let mut hs = Harness::new("edge-router");
    let a = src(1);
    let r = set_from(
        &mut hs,
        a,
        1,
        "private",
        &[(SYS_NAME, text("pwned")), (SYS_LOCATION, Value::Integer(3))],
    );
    assert_eq!(r, (7, 2), "error index points at the second varbind");
    assert_eq!(
        read_from(&mut hs, a, SYS_NAME),
        text("edge-gw-01.corp.example")
    );
}

#[test]
fn overlay_entry_bound() {
    let mut p = persona("edge-router");
    p.safety.overlay.max_entries_per_source = 2;
    let mut hs = Harness::with(p, &tree());
    let a = src(1);
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_CONTACT, text("1"))]),
        (0, 0)
    );
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_NAME, text("2"))]),
        (0, 0)
    );
    // A third distinct entry: overlay_full (v2 13 resourceUnavailable).
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_LOCATION, text("3"))]),
        (13, 1)
    );
    // Rewriting an existing entry is fine.
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_NAME, text("2b"))]),
        (0, 0)
    );
    assert_eq!(read_from(&mut hs, a, SYS_NAME), text("2b"));
    assert_eq!(
        read_from(&mut hs, a, SYS_LOCATION),
        text("Example DC, row 4")
    );
}

#[test]
fn overlay_source_bound_evicts_least_recent() {
    let mut p = persona("edge-router");
    p.safety.overlay.max_sources = 2;
    let mut hs = Harness::with(p, &tree());
    for n in 1..=5 {
        assert_eq!(
            set_from(
                &mut hs,
                src(n),
                1,
                "private",
                &[(SYS_CONTACT, text(&format!("s{n}")))]
            ),
            (0, 0)
        );
        assert!(hs.agent.overlay_sources() <= 2);
    }
    assert_eq!(read_from(&mut hs, src(5), SYS_CONTACT), text("s5"));
    assert_eq!(read_from(&mut hs, src(4), SYS_CONTACT), text("s4"));
    assert_eq!(
        read_from(&mut hs, src(1), SYS_CONTACT),
        text("noc@corp.example")
    );
}

#[test]
fn overlay_expires_after_ttl() {
    let mut hs = Harness::new("edge-router");
    let a = src(1);
    assert_eq!(
        set_from(&mut hs, a, 1, "private", &[(SYS_CONTACT, text("temp"))]),
        (0, 0)
    );
    let due = hs.agent.poll_timeout().expect("a timer");
    assert!(due <= hs.now() + Duration::from_secs(600));
    hs.env.advance(Duration::from_secs(601));
    let now = hs.now();
    hs.agent.handle_timeout(now);
    assert_eq!(hs.agent.overlay_sources(), 0);
    assert_eq!(read_from(&mut hs, a, SYS_CONTACT), text("noc@corp.example"));
}

#[test]
fn refuse_mode_printer() {
    let mut hs = Harness::new("printer");
    let a = src(1);
    // The printer has no read-write community: denied with its own codes (v1 readOnly 4).
    let vbs = vec![(oid(SYS_CONTACT), text("x"))];
    let r = response_pdu(&hs.ask_any(&set(0, "public", 9, &vbs)).unwrap());
    assert_eq!((r.error_status, r.error_index), (4, 1));
    let r = response_pdu(&hs.ask_any(&set(1, "public", 9, &vbs)).unwrap());
    assert_eq!((r.error_status, r.error_index), (6, 1));
    // With a read-write grant, refuse mode answers `refused` (notWritable 17).
    let mut p = persona("printer");
    p.communities[0].access = rsh_proto_snmp::persona::Access::ReadWrite;
    p.communities[0].write_view = Some("all".into());
    let mut hs = Harness::with(p, &tree());
    let r = response_pdu(&hs.ask_any(&set(1, "public", 9, &vbs)).unwrap());
    assert_eq!((r.error_status, r.error_index), (17, 1));
    let _ = a;
    assert_eq!(hs.agent.overlay_sources(), 0);
}
