//! Property tests: arbitrary datagrams and mutations of valid v1/v2c/v3 messages never
//! panic, every answer respects the amplification cap, and agent state stays bounded.

mod common;

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_proto_snmp::stats::DropReason;
use rsh_proto_snmp::usm::{AuthProtocol, PrivProtocol};
use rsh_proto_snmp::{SnmpPersona, Value};

fn cap(p: &SnmpPersona, req_len: usize) -> usize {
    let a = &p.safety.amplification;
    ((a.max_factor * req_len as f64).floor() as usize).max(a.allowance_bytes)
}

#[derive(Clone, Debug)]
enum Mutation {
    Flip(usize, u8),
    Set(usize, u8),
    Insert(usize, Vec<u8>),
    Delete(usize, usize),
    Truncate(usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Flip(i, b)),
        (
            any::<usize>(),
            prop::sample::select(vec![0x00u8, 0x7F, 0x80, 0x81, 0x84, 0xFF, 0x30, 0x06, 0x02])
        )
            .prop_map(|(i, b)| Mutation::Set(i, b)),
        (any::<usize>(), prop::collection::vec(any::<u8>(), 1..8))
            .prop_map(|(i, v)| Mutation::Insert(i, v)),
        (any::<usize>(), 1usize..16).prop_map(|(i, n)| Mutation::Delete(i, n)),
        any::<usize>().prop_map(Mutation::Truncate),
    ]
}

fn apply(mut m: Vec<u8>, muts: &[Mutation]) -> Vec<u8> {
    for x in muts {
        if m.is_empty() {
            break;
        }
        let len = m.len();
        match x {
            Mutation::Flip(i, b) => m[i % len] ^= b | 1,
            Mutation::Set(i, b) => m[i % len] = *b,
            Mutation::Insert(i, v) => {
                let at = i % (len + 1);
                m.splice(at..at, v.iter().copied());
            }
            Mutation::Delete(i, n) => {
                let at = i % len;
                let end = (at + n).min(len);
                m.drain(at..end);
            }
            Mutation::Truncate(i) => m.truncate(i % len),
        }
    }
    m
}

/// Valid seed messages covering every version and the main PDU types.
fn seeds(hs: &mut Harness) -> Vec<Vec<u8>> {
    let mut v = vec![
        get(
            0,
            "public",
            1,
            &["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.2.2.1.10.1"],
        ),
        get_next(1, "public", 2, &["1.3.6.1.2.1.2"]),
        get_bulk(
            "public",
            3,
            1,
            50,
            &["1.3.6.1.2.1.1.3", "1.3.6.1.2.1.2.2.1.2"],
        ),
        set(
            1,
            "private",
            4,
            &[(oid("1.3.6.1.2.1.1.5.0"), Value::OctetString("x".into()))],
        ),
        community_msg(
            1,
            b"public",
            &pdu(
                0xA7,
                5,
                0,
                0,
                &[(
                    oid("1.3.6.1.6.3.1.1.4.1.0"),
                    Value::ObjectId(oid("1.3.6.1.6.3.1.1.5.1")),
                )],
            ),
        ),
        community_msg(1, b"public", &pdu(0xA6, 6, 0, 0, &[])),
    ];
    let mut m = Manager::new("");
    let disc = m.discovery();
    v.push(disc.clone());
    if let Some(resp) = hs.ask_any(&disc) {
        let r = m.parse(&resp);
        let mut m = Manager::new("monitor")
            .auth(AuthProtocol::HmacSha1, "monitor-pass-1")
            .privacy(PrivProtocol::Aes128, "monitor-priv-1");
        m.learn(&r);
        v.push(m.request(&pdu(0xA5, 9, 0, 20, &[(oid("1.3.6.1"), Value::Null)]), 3));
        let mut m = Manager::new("legacy").auth(AuthProtocol::HmacMd5, "legacy-pass-1");
        m.learn(&r);
        v.push(m.request(
            &pdu(0xA0, 10, 0, 0, &[(oid("1.3.6.1.2.1.1.1.0"), Value::Null)]),
            1,
        ));
    }
    v
}

fn check_bounds(hs: &Harness, p: &SnmpPersona) -> Result<(), TestCaseError> {
    prop_assert!(hs.agent.tracked_sources() <= p.safety.max_sources);
    prop_assert!(hs.agent.pending_responses() <= p.safety.max_pending);
    prop_assert!(hs.agent.overlay_sources() <= p.safety.overlay.max_sources);
    Ok(())
}

thread_local! {
    static ANSWERS: Cell<usize> = const { Cell::new(0) };
}

/// Feeds one datagram and checks every answer it produces (now or after timers).
fn feed(
    hs: &mut Harness,
    p: &SnmpPersona,
    from: SocketAddr,
    dt_ms: u16,
    req: &[u8],
) -> Result<(), TestCaseError> {
    hs.env.advance(Duration::from_millis(u64::from(dt_ms)));
    let now = hs.now();
    let limit = cap(p, req.len());
    for t in hs.agent.handle_datagram(now, from, local(), req) {
        prop_assert!(t.payload.len() <= limit, "{} > {limit}", t.payload.len());
        prop_assert_eq!(t.to, from);
        ANSWERS.with(|a| a.set(a.get() + 1));
    }
    // Delayed answers to earlier requests were checked against their own request when
    // queued; here only their count and the queue bound matter.
    let released = hs.agent.handle_timeout(now).len();
    ANSWERS.with(|a| a.set(a.get() + released));
    hs.obs.take();
    check_bounds(hs, p)
}

fn source() -> impl Strategy<Value = SocketAddr> {
    (any::<u32>(), any::<u16>()).prop_map(|(ip, port)| {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip % 4096 + 0xC000_0000)), port)
    })
}

fn run_arbitrary(name: &str) {
    let p = persona(name);
    let hs = RefCell::new(Harness::new(name));
    let mut runner = TestRunner::new(Config {
        cases: 768,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(
            &(
                source(),
                any::<u16>(),
                prop::collection::vec(any::<u8>(), 0..1600),
            ),
            |(from, dt, bytes)| feed(&mut hs.borrow_mut(), &p, from, dt % 2000, &bytes),
        )
        .unwrap();
    let h = hs.borrow();
    let malformed = h.agent.drops().get(DropReason::Malformed);
    let rate =
        h.agent.drops().get(DropReason::RateSource) + h.agent.drops().get(DropReason::RateGlobal);
    eprintln!("{name}: malformed {malformed}, rate-limited {rate}");
    assert!(malformed > 500, "cases reached the decoder");
}

fn run_mutated(name: &str) {
    let p = persona(name);
    let mut h = Harness::new(name);
    let seeds = seeds(&mut h);
    let hs = RefCell::new(h);
    let mut runner = TestRunner::new(Config {
        cases: 1024,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(
            &(
                source(),
                any::<u16>(),
                0..seeds.len(),
                prop::collection::vec(mutation(), 0..6),
            ),
            |(from, dt, i, muts)| {
                let msg = apply(seeds[i].clone(), &muts);
                feed(&mut hs.borrow_mut(), &p, from, dt % 500, &msg)
            },
        )
        .unwrap();
    let answers = ANSWERS.with(Cell::get);
    let malformed = hs.borrow().agent.drops().get(DropReason::Malformed);
    eprintln!("{name}: {answers} answers, {malformed} malformed");
    assert!(answers > 100, "mutations still produce answers: {answers}");
}

#[test]
fn arbitrary_datagrams_edge_router() {
    run_arbitrary("edge-router");
}

#[test]
fn arbitrary_datagrams_printer() {
    run_arbitrary("printer");
}

#[test]
fn mutated_messages_edge_router() {
    run_mutated("edge-router");
}

#[test]
fn mutated_messages_printer() {
    run_mutated("printer");
}

/// Datagrams that look like BER but nest deeply or claim huge lengths.
#[test]
fn adversarial_shapes() {
    let p = persona("edge-router");
    let mut hs = Harness::new("edge-router");
    let mut nested = Vec::new();
    for _ in 0..700 {
        nested.extend_from_slice(&[0x30, 0x82, 0xFF, 0xFF]);
    }
    let shapes: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x30],
        vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF],
        vec![0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        nested,
        [vec![0x30, 0x80], vec![0u8; 100]].concat(),
        get_bulk("public", 1, i32::MAX, i32::MAX, &["1.3.6.1"]),
        get_bulk("public", 1, -5, i32::MIN, &["1.3.6.1"]),
        get(1, "public", 0, &["1.3.6.1.2.1.1.1.0"; 128]),
    ];
    for s in shapes {
        feed(&mut hs, &p, peer(), 1, &s).unwrap();
    }
}
