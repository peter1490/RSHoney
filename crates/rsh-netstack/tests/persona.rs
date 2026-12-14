//! Persona documents: round trips through JSON and YAML, and validation of bad values.

mod common;

use rsh_netstack::persona::{IpIdMode, ProbeReply, Provenance};
use rsh_netstack::wire::tcp::TcpFlags;
use rsh_netstack::{NetPersona, Stack, StackConfig, StackError};

const FIXTURES: [&str; 2] = ["illustrative-alpha", "illustrative-beta"];

#[test]
fn fixtures_are_illustrative_and_round_trip() {
    for name in FIXTURES {
        let p = common::persona(name);
        assert!(
            matches!(p.provenance, Provenance::Illustrative { .. }),
            "{name}"
        );
        let json = serde_json::to_string(&p).expect("json");
        let back: NetPersona = serde_json::from_str(&json).expect("json back");
        assert_eq!(back, p, "{name} via JSON");
        let yaml = serde_yaml_ng::to_string(&p).expect("yaml");
        let back: NetPersona = serde_yaml_ng::from_str(&yaml).expect("yaml back");
        assert_eq!(back, p, "{name} via YAML");
    }
}

#[test]
fn unknown_fields_are_rejected() {
    let p = common::persona("illustrative-alpha");
    let mut v = serde_json::to_value(&p).expect("value");
    v["tcp"]["syn_ack"]["windw"] = serde_json::json!(5);
    assert!(serde_json::from_value::<NetPersona>(v).is_err());
}

fn invalid(mutate: impl FnOnce(&mut NetPersona), expect: &str) {
    let mut p = common::persona("illustrative-beta");
    mutate(&mut p);
    let e = p.validate().expect_err(expect);
    assert!(
        e.problem.contains(expect),
        "{expect:?} not in {:?}",
        e.problem
    );
}

#[test]
fn validation_rejects_unusable_values() {
    invalid(|p| p.ip.ip_id = "nope".into(), "unknown IP ID generator");
    invalid(
        |p| {
            p.ip.ip_id_generators.insert(
                "x".into(),
                IpIdMode::PerDestination {
                    step: 1,
                    buckets: 0,
                },
            );
        },
        "buckets",
    );
    invalid(|p| p.tcp.syn_ack.window_scale = 15, "window_scale above 14");
    invalid(|p| p.tcp.syn_ack.mss.value = 10, "below 64");
    invalid(
        |p| p.tcp.syn_ack.ecn.setup_reply = TcpFlags(TcpFlags::ECE | TcpFlags::SYN),
        "C and E",
    );
    invalid(
        |p| p.tcp.syn_ack.retransmit.timeouts_ms.clear(),
        "entries required",
    );
    invalid(
        |p| p.tcp.open_port.ack = ProbeReply::Handshake,
        "open_port.ack",
    );
    invalid(|p| p.tcp.backlog = 0, "backlog");
    invalid(|p| p.tcp.connection.rcv_buffer = 0, "buffers");
    invalid(
        |p| p.tcp.connection.rto.min_ms = p.tcp.connection.rto.max_ms + 1,
        "rto",
    );
    invalid(|p| p.tcp.syn_ack.quirks.x2 = 0x10, "4-bit");
}

#[test]
fn a_stack_refuses_an_invalid_persona() {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.syn_ack.window_scale = 99;
    let r = Stack::new(
        StackConfig {
            hosts: vec![rsh_netstack::HostConfig {
                address: common::DECOY.into(),
                persona: std::sync::Arc::new(p),
                surface: common::surface(),
                uptime_at_origin: std::time::Duration::ZERO,
            }],
            limits: Default::default(),
        },
        common::env(1),
    );
    assert!(matches!(r, Err(StackError::Persona(_))));
}
