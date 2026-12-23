//! Scheduled traps and informs (`notifications.send`): layout (RFC 1157 §4.1.6, RFC 3416
//! §4.2.6 and §4.2.7), schedule, retries and acknowledgement. The receivers, object names and
//! values are invented.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_proto_snmp::ber::DecodeOptions;
use rsh_proto_snmp::message::{self, AnyPdu, CommunityMessage, Message, Pdu, PduType, Version};
use rsh_proto_snmp::persona::{Octets, SendDesc, SendKind, SendVarBind, SnmpPersona, V1TrapDesc};
use rsh_proto_snmp::{Transmit, Value};

const UPTIME: &str = "1.3.6.1.2.1.1.3.0";
const TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";

fn sink() -> SocketAddr {
    "192.0.2.200:162".parse().expect("address")
}

fn send(kind: SendKind, version: Version) -> SendDesc {
    SendDesc {
        to: sink(),
        version,
        community: Octets::Text("trapsink".into()),
        v3: None,
        kind,
        after_secs: 5,
        every_secs: None,
        count: None,
        trap_oid: oid("1.3.6.1.4.1.32473.0.1"),
        v1: (version == Version::V1).then(|| V1TrapDesc {
            enterprise: oid("1.3.6.1.4.1.32473"),
            agent_addr: std::net::Ipv4Addr::new(198, 51, 100, 20),
            generic: 6,
            specific: 17,
        }),
        varbinds: vec![
            SendVarBind {
                oid: oid(SYS_NAME),
                raw: None,
            },
            SendVarBind {
                oid: oid("1.3.6.1.4.1.32473.2.1.0"),
                raw: Some("02 01 2a".into()),
            },
            SendVarBind {
                oid: oid("1.3.6.1.4.1.32473.99.0"),
                raw: None,
            },
        ],
        uptime_instance: oid(UPTIME),
        trap_oid_instance: oid(TRAP_OID),
    }
}

fn agent_with(sends: Vec<SendDesc>, tweak: impl FnOnce(&mut SnmpPersona)) -> Harness {
    let mut p = persona("edge-router");
    p.notifications.send = sends;
    tweak(&mut p);
    p.validate().expect("persona");
    let mut h = Harness::with(p, &tree());
    h.agent.set_notification_source(local());
    h
}

fn after(h: &mut Harness, secs: u64) -> Vec<Transmit> {
    h.env.advance(Duration::from_secs(secs));
    let now = h.now();
    h.agent.handle_timeout(now)
}

fn decode(t: &Transmit) -> CommunityMessage {
    assert_eq!((t.to, t.from), (sink(), local()));
    let d = message::decode_message(
        &Bytes::copy_from_slice(&t.payload),
        &DecodeOptions::lenient(),
        10_000,
    );
    match d.result.expect("decodable") {
        Message::Community(m) => {
            assert_eq!(&m.community[..], b"trapsink");
            m
        }
        Message::V3(_) => panic!("v3"),
    }
}

fn standard(t: &Transmit) -> Pdu {
    match decode(t).pdu {
        AnyPdu::Standard(p) => p,
        AnyPdu::TrapV1(_) => panic!("v1 trap"),
    }
}

#[test]
fn a_v2c_trap_follows_its_schedule_and_layout() {
    let mut s = send(SendKind::Trap, Version::V2c);
    s.every_secs = Some(10);
    s.count = Some(3);
    let mut h = agent_with(vec![s], |_| {});
    assert_eq!(
        h.agent.poll_timeout(),
        Some(h.now() + Duration::from_secs(5))
    );
    assert!(after(&mut h, 4).is_empty());
    let out = after(&mut h, 1);
    assert_eq!(out.len(), 1);
    let p = standard(&out[0]);
    assert_eq!(p.pdu_type, PduType::TrapV2);
    assert_eq!((p.error_status, p.error_index), (0, 0));
    // sysUpTime.0, snmpTrapOID.0, then the configured list; an object the tree does not
    // have is left out.
    assert_eq!(
        names(&p),
        [UPTIME, TRAP_OID, SYS_NAME, "1.3.6.1.4.1.32473.2.1.0"]
    );
    assert!(matches!(p.varbinds[0].value, Value::TimeTicks(_)));
    assert_eq!(
        p.varbinds[1].value,
        Value::ObjectId(oid("1.3.6.1.4.1.32473.0.1"))
    );
    assert!(matches!(p.varbinds[2].value, Value::OctetString(_)));
    assert_eq!(p.varbinds[3].value, Value::Integer(42));
    assert_eq!(after(&mut h, 10).len(), 1);
    assert_eq!(after(&mut h, 10).len(), 1);
    assert!(after(&mut h, 100).is_empty());
    assert_eq!(h.agent.notification_counters().traps_sent, 3);
}

#[test]
fn a_v1_trap_has_the_trap_pdu_fields() {
    let mut h = agent_with(vec![send(SendKind::Trap, Version::V1)], |_| {});
    let out = after(&mut h, 5);
    let AnyPdu::TrapV1(t) = decode(&out[0]).pdu else {
        panic!("not a v1 trap");
    };
    assert_eq!(t.enterprise, oid("1.3.6.1.4.1.32473"));
    assert_eq!(&t.agent_addr[..], [198, 51, 100, 20]);
    assert_eq!((t.generic_trap, t.specific_trap), (6, 17));
    assert!(t.time_stamp > 0);
    let got: Vec<String> = t.varbinds.iter().map(|v| v.name.to_string()).collect();
    assert_eq!(got, [SYS_NAME, "1.3.6.1.4.1.32473.2.1.0"]);
}

fn inform() -> SendDesc {
    send(
        SendKind::Inform {
            timeout_ms: 2000,
            retries: 2,
        },
        Version::V2c,
    )
}

/// The receiver's acknowledgement of `request_id`.
fn ack(request_id: i32) -> Vec<u8> {
    community_msg(1, b"trapsink", &pdu(0xA2, request_id, 0, 0, &[]))
}

#[test]
fn an_unanswered_inform_is_resent_and_then_given_up() {
    let mut h = agent_with(vec![inform()], |_| {});
    let first = after(&mut h, 5);
    assert_eq!(standard(&first[0]).pdu_type, PduType::Inform);
    assert!(after(&mut h, 1).is_empty());
    for _ in 0..2 {
        let again = after(&mut h, 2);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].payload, first[0].payload);
    }
    assert!(after(&mut h, 2).is_empty());
    let c = h.agent.notification_counters();
    assert_eq!(
        (c.informs_sent, c.informs_resent, c.informs_given_up),
        (1, 2, 1)
    );
}

#[test]
fn only_the_receiver_can_acknowledge_an_inform() {
    let mut h = agent_with(vec![inform()], |_| {});
    let first = after(&mut h, 5);
    let rid = standard(&first[0]).request_id;
    let now = h.now();
    // Another address, another request id: neither settles it.
    for (from, id) in [(peer(), rid), (sink(), rid ^ 1)] {
        let out = h.agent.handle_datagram(now, from, local(), &ack(id));
        assert!(out.is_empty(), "a response is never answered");
    }
    assert_eq!(after(&mut h, 2).len(), 1);
    let now = h.now();
    assert!(
        h.agent
            .handle_datagram(now, sink(), local(), &ack(rid))
            .is_empty()
    );
    assert!(after(&mut h, 60).is_empty());
    let c = h.agent.notification_counters();
    assert_eq!(
        (c.informs_resent, c.informs_acknowledged, c.informs_given_up),
        (1, 1, 0)
    );
}

#[test]
fn outstanding_informs_are_bounded() {
    let mut s = inform();
    s.every_secs = Some(1);
    s.kind = SendKind::Inform {
        timeout_ms: 3_600_000,
        retries: 1,
    };
    let mut h = agent_with(vec![s], |p| p.notifications.max_outstanding_informs = 3);
    for _ in 0..10 {
        after(&mut h, 5);
    }
    let c = h.agent.notification_counters();
    assert_eq!((c.informs_sent, c.informs_given_up), (10, 7));
}

#[test]
fn without_a_source_address_nothing_is_sent() {
    let mut p = persona("edge-router");
    p.notifications.send = vec![send(SendKind::Trap, Version::V2c)];
    let mut h = Harness::with(p, &tree());
    assert!(after(&mut h, 5).is_empty());
    assert_eq!(h.agent.notification_counters().not_sent, 1);
    assert_eq!(h.agent.poll_timeout(), None);
}

#[test]
fn impossible_schedules_are_refused() {
    let bad = |f: &dyn Fn(&mut SendDesc)| {
        let mut p = persona("edge-router");
        let mut s = inform();
        f(&mut s);
        p.notifications.send = vec![s];
        assert!(p.validate().is_err());
    };
    bad(&|s| s.to.set_port(0));
    bad(&|s| s.to.set_ip(std::net::Ipv4Addr::UNSPECIFIED.into()));
    bad(&|s| s.version = Version::V1);
    bad(&|s| s.every_secs = Some(0));
    bad(&|s| s.varbinds[0].raw = Some("0".into()));
    bad(&|s| {
        s.kind = SendKind::Inform {
            timeout_ms: 0,
            retries: 0,
        }
    });
}
