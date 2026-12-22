//! Scheduled SNMPv3 traps and informs: USM layout (RFC 3414), discovery and time
//! synchronisation with the receiver's engine (RFC 3414 §4) and what settles an inform.
//! The receiver is written from the RFCs; `interop.rs` has net-snmp's. Names, keys and
//! addresses are invented.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_proto_snmp::ber::DecodeOptions;
use rsh_proto_snmp::message::{self, Message, ScopedData, V3Message, Version};
use rsh_proto_snmp::persona::{
    KeyDesc, Octets, SecurityLevel, SendDesc, SendKind, SnmpPersona, V3SendDesc,
};
use rsh_proto_snmp::usm::{AuthProtocol, PrivProtocol};
use rsh_proto_snmp::{Transmit, Value};

const UNKNOWN_ENGINE_IDS: &str = "1.3.6.1.6.3.15.1.1.4.0";
const NOT_IN_TIME_WINDOWS: &str = "1.3.6.1.6.3.15.1.1.2.0";
const SINK_ENGINE: &[u8] = &[0x80, 0, 0x7e, 0xd9, 3, 1, 2, 3, 4, 5, 6];

const RESPONSE: u8 = 0xA2;
const REPORT: u8 = 0xA8;
const AUTH: u8 = 1;
const AUTH_PRIV: u8 = 3;

fn sink() -> SocketAddr {
    "192.0.2.200:162".parse().expect("address")
}

fn send(kind: SendKind, level: SecurityLevel) -> SendDesc {
    SendDesc {
        to: sink(),
        version: Version::V3,
        community: Octets::default(),
        v3: Some(V3SendDesc {
            user: Octets::Text(match level {
                SecurityLevel::NoAuthNoPriv => "noauth".into(),
                _ => "monitor".into(),
            }),
            level,
            context: Octets::default(),
            receiver_engine_id: None,
        }),
        kind,
        after_secs: 5,
        every_secs: None,
        count: None,
        trap_oid: oid("1.3.6.1.4.1.32473.0.1"),
        v1: None,
        varbinds: Vec::new(),
        uptime_instance: oid("1.3.6.1.2.1.1.3.0"),
        trap_oid_instance: oid("1.3.6.1.6.3.1.1.4.1.0"),
    }
}

fn inform(level: SecurityLevel) -> SendDesc {
    send(
        SendKind::Inform {
            timeout_ms: 2000,
            retries: 2,
        },
        level,
    )
}

fn agent_with(send: SendDesc) -> Harness {
    let mut p = persona("edge-router");
    p.notifications.send = vec![send];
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

fn header(t: &Transmit) -> V3Message {
    assert_eq!((t.to, t.from), (sink(), local()));
    let d = message::decode_message(
        &Bytes::copy_from_slice(&t.payload),
        &DecodeOptions::strict(),
        64,
    );
    match d.result.expect("decodable") {
        Message::V3(m) => *m,
        Message::Community(_) => panic!("community message"),
    }
}

/// The receiver: authoritative for `SINK_ENGINE`.
fn receiver() -> Manager {
    let mut m = Manager::new("monitor")
        .auth(AuthProtocol::HmacSha1, "monitor-pass-1")
        .privacy(PrivProtocol::Aes128, "monitor-priv-1");
    m.engine_id = SINK_ENGINE.to_vec();
    m.boots = 7;
    m.time = 4000;
    m
}

/// A message of the receiver answering `msg_id`.
fn reply(m: &mut Manager, msg_id: i32, pdu_bytes: &[u8], flags: u8) -> Vec<u8> {
    m.msg_id = msg_id - 1;
    m.request(pdu_bytes, flags)
}

fn report(m: &mut Manager, msg_id: i32, counter: &str, flags: u8) -> Vec<u8> {
    let p = pdu(REPORT, 0, 0, 0, &[(oid(counter), Value::Counter32(1))]);
    if flags == 0 {
        // Discovery: no user is named.
        let user = std::mem::take(&mut m.user);
        let out = reply(m, msg_id, &p, 0);
        m.user = user;
        out
    } else {
        reply(m, msg_id, &p, flags)
    }
}

fn deliver(h: &mut Harness, from: SocketAddr, bytes: &[u8]) -> Vec<Transmit> {
    let now = h.now();
    h.agent.handle_datagram(now, from, local(), bytes)
}

fn one(mut out: Vec<Transmit>) -> Transmit {
    assert_eq!(out.len(), 1, "{out:?}");
    out.remove(0)
}

#[test]
fn a_trap_is_secured_with_this_engine_as_the_authority() {
    let mut h = agent_with(send(SendKind::Trap, SecurityLevel::AuthPriv));
    let t = one(after(&mut h, 5));
    let m = header(&t);
    // authFlag and privFlag, not reportable (RFC 3412 §6.4).
    assert_eq!(m.flags, AUTH_PRIV);
    assert!(matches!(m.data, ScopedData::Encrypted(_)));
    let engine = h.agent.engine_id().expect("engine").to_vec();
    let usm = m.usm.expect("usm");
    assert_eq!(usm.engine_id.to_vec(), engine);
    assert_eq!(usm.user, "monitor");
    assert!(usm.boots > 0);
    // Readable with the keys localised to the agent's engine id.
    let mut known = receiver();
    known.engine_id = engine.clone();
    let got = known.parse(&t.payload);
    assert_eq!(got.digest_ok, Some(true));
    assert_eq!(got.context_engine_id, engine);
    assert_eq!(got.pdu.pdu_type, message::PduType::TrapV2);
    assert_eq!(
        names(&got.pdu),
        ["1.3.6.1.2.1.1.3.0", "1.3.6.1.6.3.1.1.4.1.0"]
    );
    assert_eq!(h.agent.notification_counters().traps_sent, 1);
}

#[test]
fn an_inform_discovers_the_receiver_then_synchronises_its_clock() {
    let mut h = agent_with(inform(SecurityLevel::AuthPriv));
    let mut r = receiver();
    let ours = h.agent.engine_id().expect("engine").to_vec();

    // The probe: nothing but a reportable, empty get (RFC 3414 §4).
    let probe = one(after(&mut h, 5));
    let m = header(&probe);
    assert_eq!(m.flags, 4);
    let usm = m.usm.clone().expect("usm");
    assert!(usm.engine_id.is_empty() && usm.user.is_empty());
    let got = Manager::new("").parse(&probe.payload);
    assert_eq!(got.pdu.pdu_type, message::PduType::Get);
    assert!(got.pdu.varbinds.is_empty());

    // Discovery report: the agent now addresses the receiver's engine, clock still unknown.
    let out = deliver(
        &mut h,
        sink(),
        &report(&mut r, m.msg_id, UNKNOWN_ENGINE_IDS, 0),
    );
    let first = one(out);
    let m = header(&first);
    assert_eq!(m.flags, AUTH_PRIV | 4);
    let usm = m.usm.clone().expect("usm");
    assert_eq!(usm.engine_id.to_vec(), SINK_ENGINE);
    assert_eq!((usm.boots, usm.time), (0, 0));

    // notInTimeWindow, authenticated: the agent takes the receiver's clock.
    let out = deliver(
        &mut h,
        sink(),
        &report(&mut r, m.msg_id, NOT_IN_TIME_WINDOWS, AUTH),
    );
    let second = one(out);
    let m = header(&second);
    let usm = m.usm.clone().expect("usm");
    assert_eq!((usm.boots, usm.time), (7, 4000));
    let mut reader = receiver();
    reader.boots = 7;
    let got = reader.parse(&second.payload);
    assert_eq!(got.digest_ok, Some(true));
    assert_eq!(got.pdu.pdu_type, message::PduType::Inform);
    assert_eq!(got.context_engine_id, ours, "the data is the agent's");

    // The acknowledgement.
    let ack = pdu(RESPONSE, got.pdu.request_id, 0, 0, &[]);
    let out = deliver(&mut h, sink(), &reply(&mut r, m.msg_id, &ack, AUTH_PRIV));
    assert!(out.is_empty(), "a response is never answered");
    assert!(after(&mut h, 60).is_empty());
    let c = h.agent.notification_counters();
    assert_eq!(
        (
            c.informs_sent,
            c.informs_resent,
            c.informs_acknowledged,
            c.informs_given_up
        ),
        (1, 0, 1, 0)
    );
}

#[test]
fn a_resent_inform_has_a_new_msg_id_and_the_present_time() {
    let mut s = inform(SecurityLevel::AuthNoPriv);
    s.v3.as_mut().expect("v3").receiver_engine_id = Some("80007ed903010203040506".into());
    let mut h = agent_with(s);
    let mut r = receiver();
    let first = one(after(&mut h, 5));
    let m = header(&first);
    // The engine id is configured: no probe.
    assert_eq!(m.usm.clone().expect("usm").engine_id.to_vec(), SINK_ENGINE);
    let synced = one(deliver(
        &mut h,
        sink(),
        &report(&mut r, m.msg_id, NOT_IN_TIME_WINDOWS, AUTH),
    ));
    let before = header(&synced);
    let again = one(after(&mut h, 2));
    let resent = header(&again);
    assert_ne!(resent.msg_id, before.msg_id);
    assert_eq!(resent.usm.clone().expect("usm").time, 4002);
    // The response to the earlier sending still settles it.
    let got = r.parse(&synced.payload);
    let ack = pdu(RESPONSE, got.pdu.request_id, 0, 0, &[]);
    deliver(&mut h, sink(), &reply(&mut r, before.msg_id, &ack, AUTH));
    assert_eq!(h.agent.notification_counters().informs_acknowledged, 1);
}

#[test]
fn only_an_authentic_response_settles_an_inform() {
    let mut s = inform(SecurityLevel::AuthNoPriv);
    s.v3.as_mut().expect("v3").receiver_engine_id = Some("80007ed903010203040506".into());
    let mut h = agent_with(s);
    let mut r = receiver();
    let sent = one(after(&mut h, 5));
    let msg_id = header(&sent).msg_id;
    let rid = r.parse(&sent.payload).pdu.request_id;
    let ack = pdu(RESPONSE, rid, 0, 0, &[]);

    // Wrong key.
    let mut wrong = receiver().auth(AuthProtocol::HmacSha1, "not-the-password");
    // Too little protection.
    let mut plain = receiver();
    // Another engine.
    let mut other = receiver();
    other.engine_id = vec![0x80, 0, 0, 0, 9, 9, 9];
    for bytes in [
        reply(&mut wrong, msg_id, &ack, AUTH),
        reply(&mut plain, msg_id, &ack, 0),
        reply(&mut other, msg_id, &ack, AUTH),
        reply(&mut r, msg_id, &pdu(RESPONSE, rid ^ 1, 0, 0, &[]), AUTH),
        // A clock report without authentication teaches nothing.
        report(&mut r, msg_id, NOT_IN_TIME_WINDOWS, 0),
    ] {
        assert!(deliver(&mut h, sink(), &bytes).is_empty());
    }
    // The right message from another address is an ordinary datagram.
    deliver(&mut h, peer(), &reply(&mut r, msg_id, &ack, AUTH));
    assert_eq!(h.agent.notification_counters().informs_acknowledged, 0);
    deliver(&mut h, sink(), &reply(&mut r, msg_id, &ack, AUTH));
    assert_eq!(h.agent.notification_counters().informs_acknowledged, 1);
}

#[test]
fn reports_cannot_keep_the_agent_sending() {
    let mut h = agent_with(inform(SecurityLevel::AuthPriv));
    let mut sent = one(after(&mut h, 5));
    let mut follows = 0;
    // Every report names another engine.
    for n in 0..20u8 {
        let mut r = receiver();
        r.engine_id = vec![0x80, 0, 0, 0, 3, n];
        let msg_id = header(&sent).msg_id;
        let out = deliver(
            &mut h,
            sink(),
            &report(&mut r, msg_id, UNKNOWN_ENGINE_IDS, 0),
        );
        if let Some(t) = out.into_iter().next() {
            follows += 1;
            sent = t;
        }
    }
    assert_eq!(follows, 3);
    // The ordinary retries end it.
    for _ in 0..2 {
        assert_eq!(after(&mut h, 2).len(), 1);
    }
    assert!(after(&mut h, 2).is_empty());
    assert_eq!(h.agent.notification_counters().informs_given_up, 1);
}

#[test]
fn an_inform_without_authentication_needs_only_the_engine_id() {
    let mut h = agent_with(inform(SecurityLevel::NoAuthNoPriv));
    let mut r = Manager::new("noauth");
    r.engine_id = SINK_ENGINE.to_vec();
    let probe = one(after(&mut h, 5));
    let sent = one(deliver(
        &mut h,
        sink(),
        &report(&mut r, header(&probe).msg_id, UNKNOWN_ENGINE_IDS, 0),
    ));
    let m = header(&sent);
    assert_eq!(m.flags, 4);
    let got = r.parse(&sent.payload);
    let ack = pdu(RESPONSE, got.pdu.request_id, 0, 0, &[]);
    deliver(&mut h, sink(), &reply(&mut r, m.msg_id, &ack, 0));
    assert_eq!(h.agent.notification_counters().informs_acknowledged, 1);
}

#[test]
fn impossible_v3_notifications_are_refused() {
    let refused = |change: &dyn Fn(&mut SnmpPersona, &mut SendDesc)| {
        let mut p = persona("edge-router");
        let mut s = inform(SecurityLevel::AuthPriv);
        change(&mut p, &mut s);
        p.notifications.send = vec![s];
        assert!(p.validate().is_err());
    };
    refused(&|_, s| s.v3 = None);
    refused(&|_, s| s.version = Version::V2c);
    refused(&|p, _| p.versions.v3 = false);
    refused(&|_, s| s.v3.as_mut().expect("v3").user = Octets::Text("nobody".into()));
    refused(&|_, s| s.v3.as_mut().expect("v3").user = Octets::Text("noauth".into()));
    refused(&|_, s| s.v3.as_mut().expect("v3").receiver_engine_id = Some("0102".into()));
    refused(&|_, s| {
        s.kind = SendKind::Trap;
        s.v3.as_mut().expect("v3").receiver_engine_id = Some("80007ed903010203040506".into());
    });
    // A localised key is bound to the agent's engine id, so it cannot protect an inform.
    refused(&|p, _| {
        let users = &mut p.v3.as_mut().expect("v3").users;
        let auth = users[0].auth.as_mut().expect("auth");
        auth.key = KeyDesc::Localized {
            hex: "00".repeat(20),
        };
    });
    // v1 and v2c still need their community.
    refused(&|_, s| {
        s.version = Version::V2c;
        s.v3 = None;
    });
}

proptest::proptest! {
    // Each case derives the users' keys, which is slow without optimisation.
    #![proptest_config(proptest::prelude::ProptestConfig { cases: 24, ..Default::default() })]

    /// Damaged replies to an authenticated inform never settle it and never break anything.
    #[test]
    fn damaged_replies_never_settle_an_inform(
        flips in proptest::collection::vec((0usize..200, 1u8..=255), 1..5),
        cut in 0usize..200,
        noise in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300),
    ) {
        let mut s = inform(SecurityLevel::AuthNoPriv);
        s.v3.as_mut().expect("v3").receiver_engine_id = Some("80007ed903010203040506".into());
        let mut h = agent_with(s);
        let mut r = receiver();
        let sent = one(after(&mut h, 5));
        let msg_id = header(&sent).msg_id;
        let rid = r.parse(&sent.payload).pdu.request_id;
        let good = reply(&mut r, msg_id, &pdu(RESPONSE, rid, 0, 0, &[]), AUTH);
        let mut bad = good.clone();
        for (at, mask) in flips {
            let at = at % bad.len();
            bad[at] ^= mask;
        }
        if bad != good {
            deliver(&mut h, sink(), &bad);
        }
        deliver(&mut h, sink(), &good[..cut % good.len()]);
        deliver(&mut h, sink(), &noise);
        proptest::prop_assert_eq!(h.agent.notification_counters().informs_acknowledged, 0);
    }
}
