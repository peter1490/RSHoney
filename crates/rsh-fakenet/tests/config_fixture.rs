//! The illustrative descriptor deserialises, validates and starts; configs and events are
//! serde round-trippable.

use std::sync::Arc;

use rsh_base::SystemEnv;
use rsh_fakenet::{
    Answer, EventContext, FakeNet, FakeNetConfig, FakeNetDeps, FakeNetEvent, Protocol, Selector,
    SinkAddressing, Verdict,
};

const FIXTURE: &str = include_str!("fixtures/illustrative-fakenet.yaml");

#[tokio::test]
async fn illustrative_fixture_loads_and_starts() {
    assert!(FIXTURE.starts_with("# UNVERIFIED — not captured from a reference system"));
    let cfg: FakeNetConfig = serde_yaml_ng::from_str(FIXTURE).expect("fixture parses");
    cfg.validate().expect("fixture validates");
    assert!(matches!(cfg.dns.sink, SinkAddressing::PerName { .. }));
    assert!(!cfg.fetch.enabled);
    assert_eq!(cfg.fetch.decoys, Selector::None);
    assert_eq!(cfg.tcp.behaviour_for(6667).label.as_deref(), Some("irc"));
    let handle = FakeNet::start(cfg, FakeNetDeps::default(), Arc::new(SystemEnv::new()))
        .await
        .expect("fixture starts");
    assert!(handle.ca_cert_pem().unwrap().contains("BEGIN CERTIFICATE"));
    assert_eq!(handle.bound().tcp.len(), 1);
    assert!(!handle.shutdown().await.forced);
}

#[test]
fn unknown_fields_are_rejected() {
    let bad = "dns:\n  ttl: 5\n  recurse_to: 8.8.8.8\n";
    assert!(serde_yaml_ng::from_str::<FakeNetConfig>(bad).is_err());
}

#[test]
fn fetch_policy_cannot_name_other_schemes() {
    let yaml = "fetch:\n  enabled: true\n  schemes: [gopher]\n";
    let cfg: FakeNetConfig = serde_yaml_ng::from_str(yaml).unwrap();
    assert!(cfg.validate().is_err());
}

#[test]
fn default_config_roundtrips_through_json() {
    let cfg = FakeNetConfig::default();
    let json = serde_json::to_string(&cfg).unwrap();
    let back: FakeNetConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(serde_json::to_string(&back).unwrap(), json);
}

#[test]
fn events_serialise_with_tags() {
    let v = Verdict {
        ctx: EventContext {
            time_unix_ms: 1,
            conn_id: 2,
            transport: rsh_base::Transport::Tcp,
            client: "10.9.0.2:1".parse().unwrap(),
            destination: "10.66.0.1:80".parse().unwrap(),
            destination_name: Some("c2.example".into()),
            destination_port: 80,
            session: None,
            tls: false,
            gateway: None,
        },
        protocol: Protocol::Http,
        summary: "GET c2.example/".into(),
        answer: Answer::Refused { reason: "x".into() },
        bytes_in: 1,
        bytes_out: 2,
        payload: None,
        mail: None,
        dns: None,
        notes: vec![],
    };
    let json = serde_json::to_value(FakeNetEvent::Verdict(v.clone())).unwrap();
    assert_eq!(json["event"], "verdict");
    assert_eq!(json["answer"]["outcome"], "refused");
    assert_eq!(json["protocol"], "http");
    let back: FakeNetEvent = serde_json::from_value(json).unwrap();
    assert_eq!(back, FakeNetEvent::Verdict(v));
}
