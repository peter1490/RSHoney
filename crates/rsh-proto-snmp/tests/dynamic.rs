//! Dynamic values under `rsh_base::TestEnv`: uptime, counters and their wrap, interface
//! counter consistency, fact templates, statistics and DateAndTime.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::TestEnv;
use rsh_proto_snmp::persona::ClockDesc;
use rsh_proto_snmp::{SnmpPersona, Value};

const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
const IF_IN_OCTETS_1: &str = "1.3.6.1.2.1.2.2.1.10.1";
const IF_IN_UCAST_1: &str = "1.3.6.1.2.1.2.2.1.11.1";
const IF_OUT_OCTETS_1: &str = "1.3.6.1.2.1.2.2.1.16.1";
const IF_HC_IN_1: &str = "1.3.6.1.2.1.31.1.1.1.6.1";
const IF_HC_OUT_1: &str = "1.3.6.1.2.1.31.1.1.1.10.1";

fn values(hs: &mut Harness, oids: &[&str]) -> Vec<Value> {
    let resp = hs.ask(&get(1, "public", 1, oids)).expect("response");
    response_pdu(&resp)
        .varbinds
        .into_iter()
        .map(|v| v.value)
        .collect()
}

fn no_jitter() -> SnmpPersona {
    let mut p = persona("edge-router");
    for s in p.series.values_mut() {
        s.jitter = 0.0;
    }
    p
}

#[test]
fn uptime_follows_the_env_clock() {
    let mut hs = Harness::new("edge-router");
    // Agent clock booted at 1766000030; TestEnv starts at 1767225600 (2026-01-01T00:00Z).
    let base = (1_767_225_600u32 - 1_766_000_030) * 100;
    assert_eq!(values(&mut hs, &[SYS_UPTIME]), vec![Value::TimeTicks(base)]);
    hs.env.advance(Duration::from_millis(12_345));
    assert_eq!(
        values(&mut hs, &[SYS_UPTIME]),
        vec![Value::TimeTicks(base + 1234)]
    );
}

#[test]
fn uptime_wraps_at_2_pow_32_centiseconds() {
    let mut p = persona("edge-router");
    // 500 days of uptime: 4 320 000 000 centiseconds, past 2^32.
    p.clocks
        .insert("agent".into(), ClockDesc::UpForSecs(500 * 86_400));
    let mut hs = Harness::with(p, &tree());
    assert_eq!(
        values(&mut hs, &[SYS_UPTIME]),
        vec![Value::TimeTicks((4_320_000_000u64 - (1u64 << 32)) as u32)]
    );
}

#[test]
fn counter32_wraps_and_counter64_stays_consistent() {
    let mut hs = Harness::with(no_jitter(), &tree());
    let v0 = values(&mut hs, &[IF_IN_OCTETS_1, IF_HC_IN_1]);
    assert_eq!(
        v0,
        vec![
            Value::Counter32(4_294_000_000),
            Value::Counter64(4_294_000_000)
        ]
    );
    // 125 000 octets/s for 10 s: the 32-bit counter wraps, the 64-bit one does not.
    hs.env.advance(Duration::from_secs(10));
    let v1 = values(&mut hs, &[IF_IN_OCTETS_1, IF_HC_IN_1, IF_IN_UCAST_1]);
    let hc = 4_294_000_000u64 + 1_250_000;
    assert_eq!(v1[0], Value::Counter32((hc % (1 << 32)) as u32));
    assert_eq!(v1[1], Value::Counter64(hc));
    assert_eq!(v1[2], Value::Counter32((hc / 800) as u32));
    // The 64-bit out counter wraps at 2^64 after ~2.2 s at 250 000 octets/s.
    let v2 = values(&mut hs, &[IF_OUT_OCTETS_1, IF_HC_OUT_1]);
    let out = 18_446_744_073_709_000_000u64.wrapping_add(2_500_000);
    assert_eq!(v2[1], Value::Counter64(out));
    assert_eq!(v2[0], Value::Counter32(out as u32));
}

#[test]
fn jittered_counters_are_monotonic_and_coherent() {
    let env = Arc::new(TestEnv::new(1_767_225_600, 7));
    let mut hs = Harness::with_env(persona("edge-router"), &tree(), env);
    let mut last_hc = 0u64;
    for _ in 0..50 {
        hs.env.advance(Duration::from_millis(700));
        let v = values(&mut hs, &[IF_IN_OCTETS_1, IF_HC_IN_1]);
        let (Value::Counter32(lo), Value::Counter64(hc)) = (&v[0], &v[1]) else {
            panic!("{v:?}")
        };
        assert_eq!(
            u64::from(*lo),
            hc % (1 << 32),
            "32-bit view of the same series"
        );
        assert!(*hc >= last_hc, "monotonic");
        // 125 000/s ± 20 % over 0.7 s.
        if last_hc != 0 {
            let inc = hc - last_hc;
            assert!((70_000..=105_000).contains(&inc), "{inc}");
        }
        last_hc = *hc;
    }
}

#[test]
fn same_seed_same_values() {
    let run = || {
        let env = Arc::new(TestEnv::new(1_767_225_600, 42));
        let mut hs = Harness::with_env(persona("edge-router"), &tree(), env);
        hs.env.advance(Duration::from_secs(3));
        values(&mut hs, &[IF_IN_OCTETS_1, "1.3.6.1.4.1.32473.2.6.0"])
    };
    assert_eq!(run(), run());
}

#[test]
fn templates_and_facts() {
    let mut hs = Harness::new("edge-router");
    let v = values(
        &mut hs,
        &[
            "1.3.6.1.2.1.1.4.0",
            "1.3.6.1.2.1.1.5.0",
            "1.3.6.1.2.1.1.6.0",
            "1.3.6.1.2.1.4.20.1.1.192.0.2.10",
        ],
    );
    assert_eq!(
        v,
        vec![
            Value::OctetString(Bytes::from_static(b"noc@corp.example")),
            Value::OctetString(Bytes::from_static(b"edge-gw-01.corp.example")),
            Value::OctetString(Bytes::from_static(b"Example DC, row 4")),
            Value::IpAddress(Bytes::from_static(&[192, 0, 2, 10])),
        ]
    );
    // The same tree under the printer persona renders the printer's facts.
    let mut hs = Harness::new("printer");
    let resp = hs
        .ask_any(&get(1, "public", 1, &["1.3.6.1.2.1.1.5.0"]))
        .unwrap();
    let v = &response_pdu(&resp).varbinds[0].value;
    let Value::OctetString(s) = v else {
        panic!("{v:?}")
    };
    assert!(!s.is_empty());
    assert_ne!(s.as_ref(), b"edge-gw-01.corp.example");
}

#[test]
fn stat_counters_count_live_traffic() {
    let mut hs = Harness::new("edge-router");
    let in_pkts = "1.3.6.1.2.1.11.1.0";
    let bad = "1.3.6.1.2.1.11.4.0";
    let v = values(&mut hs, &[in_pkts, bad]);
    // stats_initial: snmp_in_pkts 1000; this request is the 1001st.
    assert_eq!(v, vec![Value::Counter32(1001), Value::Counter32(0)]);
    assert!(hs.ask(&get(1, "wrong", 2, &[in_pkts])).is_none());
    let v = values(&mut hs, &[in_pkts, bad]);
    assert_eq!(v, vec![Value::Counter32(1003), Value::Counter32(1)]);
}

#[test]
fn date_and_time_with_zone() {
    let mut hs = Harness::new("edge-router");
    hs.env.advance(Duration::from_millis(3_723_400)); // 01:02:03.4 UTC
    let v = values(&mut hs, &["1.3.6.1.2.1.25.1.2.0"]);
    // Local time at +01:00: 2026-01-01 02:02:03.4 +01:00.
    assert_eq!(
        v,
        vec![Value::OctetString(Bytes::from_static(&[
            0x07, 0xEA, 1, 1, 2, 2, 3, 4, b'+', 1, 0
        ]))]
    );
}

#[test]
fn jitter_gauge_and_engine_objects() {
    let mut hs = Harness::new("edge-router");
    for _ in 0..20 {
        let v = values(&mut hs, &["1.3.6.1.4.1.32473.2.6.0"]);
        let Value::Gauge32(g) = v[0] else {
            panic!("{v:?}")
        };
        assert!((35..=45).contains(&g), "{g}");
    }
    let v = values(
        &mut hs,
        &[
            "1.3.6.1.6.3.10.2.1.1.0",
            "1.3.6.1.6.3.10.2.1.2.0",
            "1.3.6.1.6.3.10.2.1.3.0",
        ],
    );
    let engine = hs.agent.engine_id().unwrap().to_vec();
    assert_eq!(v[0], Value::OctetString(Bytes::from(engine)));
    assert_eq!(v[1], Value::Integer(7));
    assert_eq!(
        v[2],
        Value::Integer(i64::from(1_767_225_600u32 - 1_766_000_030))
    );
}
