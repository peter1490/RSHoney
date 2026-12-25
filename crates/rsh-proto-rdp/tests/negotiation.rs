//! X.224 negotiation driven by persona rules.

mod common;

use common::*;
use rsh_proto_rdp::persona::{SelectionOutcome, ViolationAction, ViolationKind};
use rsh_proto_rdp::{DisconnectReason, NegotiationResult, RdpEvent, SecurityProtocol, Stage};

#[tokio::test(start_paused = true)]
async fn nla_persona_selects_hybrid_ex_for_mstsc_style_request() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    c.send(&connection_request(Some("Administr"), Some(0x0b)))
        .await;
    let cc = c.read_tpkt().await;
    assert_eq!(
        cc,
        [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08,
            0x00, 0x08, 0x00, 0x00, 0x00
        ]
    );
    drop(c);
    let summary = server.await.unwrap().unwrap();
    assert_eq!(summary.cookie.as_deref(), Some("Administr"));
    assert_eq!(summary.requested_protocols, Some(0x0b));
    assert_eq!(
        summary.negotiation,
        Some(NegotiationResult::Selected {
            protocol: SecurityProtocol::HybridEx,
            flags: 0x1f
        })
    );
    assert_eq!(summary.disconnect, DisconnectReason::PeerClosed);
    assert_eq!(summary.stage, Stage::Credssp);
    // The cookie is captured as a user-name hint.
    let creds = rec.credentials();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].1.username.as_deref(), Some("Administr"));
    assert!(matches!(
        rec.events().first(),
        Some(RdpEvent::ConnectionRequest { .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn nmap_probe_gets_hybrid() {
    // nmap's RDP service probe: cookie "nmap", requestedProtocols = SSL | HYBRID.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    c.send(&connection_request(Some("nmap"), Some(0x03))).await;
    let cc = c.read_tpkt().await;
    assert_eq!(&cc[11..], [0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn spec_request_for_standard_security_is_refused_with_failure_code() {
    // [MS-RDPBCGR] 4.1.1 asks for PROTOCOL_RDP only.
    let spec_cr = [
        0x03, 0x00, 0x00, 0x2c, 0x27, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0x6f, 0x6f, 0x6b,
        0x69, 0x65, 0x3a, 0x20, 0x6d, 0x73, 0x74, 0x73, 0x68, 0x61, 0x73, 0x68, 0x3d, 0x65, 0x6c,
        0x74, 0x6f, 0x6e, 0x73, 0x0d, 0x0a, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for (fixture, code) in [
        ("illustrative-windows-server-nla", 5u8),
        ("illustrative-windows-server-tls", 1u8),
    ] {
        let (mut c, server) = start(persona(fixture), Recorder::new());
        c.send(&spec_cr).await;
        let all = c.read_to_end().await;
        assert_eq!(
            all,
            [
                0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08,
                0x00, code, 0x00, 0x00, 0x00
            ]
        );
        let summary = server.await.unwrap().unwrap();
        assert_eq!(
            summary.disconnect,
            DisconnectReason::NegotiationFailed { code: code.into() }
        );
        assert_eq!(summary.cookie.as_deref(), Some("eltons"));
    }
}

#[tokio::test(start_paused = true)]
async fn legacy_request_without_negotiation_is_handled_per_persona() {
    let mut p = persona("illustrative-windows-server-nla");
    let (mut c, server) = start(p.clone(), Recorder::new());
    c.send(&connection_request(Some("x"), None)).await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::Refused
    );

    p.negotiation.without_negotiation_request = SelectionOutcome::Fail { code: 2 };
    let (mut c, server) = start(p, Recorder::new());
    c.send(&connection_request(None, None)).await;
    let all = c.read_to_end().await;
    assert_eq!(&all[11..], [0x03, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]);
    server.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn tls_persona_selects_ssl_and_echo_policy_applies() {
    let mut p = persona("illustrative-windows-server-tls");
    p.x224.confirm_dst_ref = rsh_proto_rdp::persona::RefPolicy::EchoClientSourceRef;
    let (mut c, server) = start(p, Recorder::new());
    let mut cr = connection_request(None, Some(0x03));
    cr[8] = 0xbe; // client src-ref = 0xbeef
    cr[9] = 0xef;
    c.send(&cr).await;
    let cc = c.read_tpkt().await;
    assert_eq!(&cc[6..8], [0xbe, 0xef]);
    assert_eq!(&cc[15..19], [0x01, 0, 0, 0]);
    drop(c);
    let s = server.await.unwrap().unwrap();
    assert!(s.tls.is_some());
}

#[tokio::test(start_paused = true)]
async fn violations_follow_the_persona() {
    // TLS ClientHello straight away: not TPKT. Persona says X.224 Disconnect Request.
    let mut p = persona("illustrative-windows-server-nla");
    p.violations.not_tpkt = ViolationAction::X224Disconnect { reason: 0 };
    let rec = Recorder::new();
    let (mut c, server) = start(p, rec.clone());
    c.send(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01]).await;
    let all = c.read_to_end().await;
    assert_eq!(
        all,
        [
            0x03, 0x00, 0x00, 0x0b, 0x06, 0x80, 0x00, 0x00, 0x12, 0x34, 0x00
        ]
    );
    let s = server.await.unwrap().unwrap();
    assert_eq!(
        s.disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::NotTpkt
        }
    );
    assert_eq!(s.anomalies, 1);

    // Bad negotiation length: default close.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    let mut cr = connection_request(None, Some(3));
    cr[13] = 9;
    c.send(&cr).await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::BadNegotiationRequest
        }
    );

    // A Data TPDU instead of a Connection Request.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    c.send(&data(&[0x28])).await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::UnexpectedTpdu
        }
    );
}

#[tokio::test(start_paused = true)]
async fn hang_waits_for_the_persona_timeout() {
    let mut p = persona("illustrative-windows-server-nla");
    p.violations.bad_connection_request = ViolationAction::Hang;
    p.timeouts.hang_ms = 5_000;
    let (mut c, server) = start(p, Recorder::new());
    c.send(&tpkt(&[0x10, 0xe0, 0, 0, 0, 0, 0])).await;
    let before = tokio::time::Instant::now();
    let s = server.await.unwrap().unwrap();
    assert!(before.elapsed() >= std::time::Duration::from_millis(5_000));
    assert_eq!(
        s.disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::BadConnectionRequest
        }
    );
    drop(c);
}

#[tokio::test(start_paused = true)]
async fn silent_client_times_out() {
    let (c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::Timeout);
    assert_eq!(s.stage, Stage::ConnectionRequest);
    drop(c);
}

#[tokio::test(start_paused = true)]
async fn misconfiguration_is_an_error() {
    struct NoServices;
    impl rsh_proto_rdp::RdpHandler for NoServices {
        fn on_event(&self, _: &rsh_base::ConnInfo, _: RdpEvent) {}
    }
    let (_c, server) = start(
        persona("illustrative-windows-server-nla"),
        std::sync::Arc::new(NoServices),
    );
    assert!(server.await.unwrap().is_err());

    let mut p = persona("illustrative-windows-server-tls");
    p.negotiation.otherwise = SelectionOutcome::Select {
        protocol: SecurityProtocol::Rdstls,
        flags: None,
    };
    assert!(p.validate().is_err());
}

#[test]
fn fixtures_validate_and_round_trip_through_json() {
    for name in [
        "illustrative-windows-server-nla",
        "illustrative-windows-server-tls",
    ] {
        let p = persona(name);
        p.validate().unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: rsh_proto_rdp::RdpPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p, "{name}");
    }
    // Unknown keys are rejected rather than ignored.
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/illustrative-windows-server-nla.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .replace("descriptor:", "descriptr:");
    assert!(serde_yaml_ng::from_str::<rsh_proto_rdp::RdpPersona>(&text).is_err());
}

#[test]
fn captured_personas_validate_round_trip_and_bound_their_lists() {
    for name in ["persona", "persona-tls", "persona-tls-nokey", "persona-rdp"] {
        let p = persona(&format!("captured-xrdp-0.10.1/{name}"));
        p.validate().unwrap();
        let json = serde_json::to_string(&p).unwrap();
        let back: rsh_proto_rdp::RdpPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p, "{name}");
    }
    let good = persona("captured-xrdp-0.10.1/persona");
    let changes: &[fn(&mut rsh_proto_rdp::RdpPersona)] = &[
        |p| {
            let b = p.before_client_info.as_mut().unwrap();
            b.ignored_exchange_lengths = vec![72; 17];
        },
        |p| {
            let a = p.activation.as_mut().unwrap();
            a.dynamic_channels.as_mut().unwrap().static_channel = "drdynvc-".to_owned();
        },
        |p| {
            let a = p.activation.as_mut().unwrap();
            let d = a.dynamic_channels.as_mut().unwrap();
            d.channels[0].data_on_open = vec![0; 1501];
        },
        |p| {
            let a = p.activation.as_mut().unwrap();
            let d = a.dynamic_channels.as_mut().unwrap();
            d.capability_versions = vec![2; 17];
        },
        |p| {
            let a = p.activation.as_mut().unwrap();
            let c = a.reading.capability_reading.as_mut().unwrap();
            let one = c.minimum_data[0];
            c.minimum_data = vec![one; 65];
        },
    ];
    for change in changes {
        let mut p = good.clone();
        change(&mut p);
        assert!(p.validate().is_err());
    }
}
