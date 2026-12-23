//! A connection event carrying a client SYN with every field set, and its flat values.
//! Illustrative values, not a captured packet.

use rsh_core::Event;
use rsh_core::event::{ClientSynDetail, Dataset, FlatValue, SynIpDetail};

pub fn event() -> Event {
    let mut e = super::core_samples::sample_events()
        .into_iter()
        .find(|e| e.event.dataset == Dataset::Connection)
        .expect("a connection sample");
    e.event.id = Some("syn-1".into());
    let mut syn = ClientSynDetail {
        headers: Some("4500003c".into()),
        port_state: Some("open".into()),
        window: Some(u16::MAX),
        seq: Some(u32::MAX),
        ack: Some(0),
        flags: Some("S".into()),
        x2: Some(1),
        urgent: Some(2),
        layout: Some("M,S,T,N,W".into()),
        mss: Some(1460),
        window_scale: Some(u8::MAX),
        sack_permitted: Some(true),
        timestamp: Some((7, u32::MAX)),
        options_malformed: Some(false),
        data_after_eol: Some(true),
        ecn_setup: Some(false),
        payload_len: Some(u64::from(u32::MAX) + 1),
        ..Default::default()
    };
    syn.ip = Some(SynIpDetail {
        version: Some(4),
        ttl: Some(64),
        tos: Some(8),
        df: Some(true),
        id: Some(u16::MAX),
        total_length: Some(60),
        options: Some(String::new()),
        flow_label: Some(0),
        ..Default::default()
    });
    e.rshoney
        .connection
        .get_or_insert_with(Default::default)
        .client_syn = Some(syn);
    e
}

pub fn expected() -> Vec<(&'static str, FlatValue)> {
    let text = |s: &str| FlatValue::String(s.into());
    let n = FlatValue::UInt;
    let b = FlatValue::Bool;
    [
        ("headers", text("4500003c")),
        ("port_state", text("open")),
        ("ip_version", n(4)),
        ("ip_ttl", n(64)),
        ("ip_tos", n(8)),
        ("ip_df", b(true)),
        ("ip_id", n(65_535)),
        ("ip_total_length", n(60)),
        ("ip_options", text("")),
        ("ip_flow_label", n(0)),
        ("window", n(65_535)),
        ("seq", n(u64::from(u32::MAX))),
        ("ack", n(0)),
        ("flags", text("S")),
        ("x2", n(1)),
        ("urgent", n(2)),
        ("layout", text("M,S,T,N,W")),
        ("mss", n(1460)),
        ("window_scale", n(255)),
        ("sack_permitted", b(true)),
        ("timestamp_value", n(7)),
        ("timestamp_echo", n(u64::from(u32::MAX))),
        ("options_malformed", b(false)),
        ("data_after_eol", b(true)),
        ("ecn_setup", b(false)),
        ("payload_len", n(u64::from(u32::MAX) + 1)),
    ]
    .into_iter()
    .map(|(field, v)| (column(field), v))
    .collect()
}

fn column(field: &str) -> &'static str {
    let name = format!("rshoney_connection_client_syn_{field}");
    rsh_store::events::ColumnRef::by_name(&name)
        .unwrap_or_else(|| panic!("no column {name}"))
        .name()
}
