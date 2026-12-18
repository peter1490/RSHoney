//! TLS without NLA: MCS connect, channel joins and the Client Info PDU decided by `AuthPolicy`.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_rdp::persona::{ViolationAction, ViolationKind};
use rsh_proto_rdp::{CredentialSource, DisconnectReason, RdpEvent, Stage};

const TLS: &str = "illustrative-windows-server-tls";

async fn negotiate_ssl(c: &mut Client) {
    c.send(&connection_request(Some("alice"), Some(0x01))).await;
    let cc = c.read_tpkt().await;
    assert_eq!(
        &cc[11..19],
        [0x02, 0x1f, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00]
    );
}

#[tokio::test(start_paused = true)]
async fn accepted_client_info_password() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona(TLS), rec.clone());
    negotiate_ssl(&mut c).await;
    mcs_through_ending(&mut c, 0x01, 1, HONEY_USER, HONEY_PASSWORD, 9).await;
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
    assert_eq!(s.stage, Stage::Finished);
    assert_eq!(s.authenticated_principal.as_deref(), Some(HONEY_USER));
    assert_eq!(s.credssp_client_version, None);
    let creds = rec.credentials();
    assert_eq!(creds.len(), 2);
    let (source, cred, decision) = &creds[1];
    assert_eq!(*source, CredentialSource::ClientInfo);
    assert_eq!(cred.mechanism, "rdp-client-info");
    assert_eq!(cred.username.as_deref(), Some(HONEY_USER));
    assert_eq!(cred.domain.as_deref(), Some("CORP"));
    assert_eq!(cred.workstation.as_deref(), Some("ELTONS-DEV2"));
    assert_eq!(
        cred.secret,
        CapturedSecret::Plaintext {
            password: HONEY_PASSWORD.to_owned()
        }
    );
    assert!(matches!(decision, Some(AuthDecision::Accept { .. })));

    let events = rec.events();
    let info = events.iter().find_map(|e| match e {
        RdpEvent::ClientInfo { info } => Some(info.clone()),
        _ => None,
    });
    let info = info.expect("client info event");
    let ext = info.extended.expect("extended info");
    assert_eq!(ext.client_address, "192.0.2.10");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::ClientData { h221_key, .. } if h221_key == "Duca"))
    );
}

#[tokio::test(start_paused = true)]
async fn rejected_client_info_password_gets_rejected_ending() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona(TLS), rec.clone());
    negotiate_ssl(&mut c).await;
    // ERRINFO 12 from the persona's `rejected` ending.
    mcs_through_ending(&mut c, 0x01, 1, "administrator", "hunter2", 12).await;
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
    assert_eq!(s.authenticated_principal, None);
    let (_, cred, decision) = rec.credentials().pop().unwrap();
    assert_eq!(cred.username.as_deref(), Some("administrator"));
    assert_eq!(decision, Some(AuthDecision::Reject));
}

#[tokio::test(start_paused = true)]
async fn mismatched_server_selected_protocol_is_a_violation() {
    let mut p = persona(TLS);
    p.violations.selected_protocol_mismatch = ViolationAction::McsDisconnect { reason: 2 };
    let (mut c, server) = start(p, Recorder::new());
    negotiate_ssl(&mut c).await;
    // A downgrade attempt: the client claims standard RDP security was negotiated.
    c.send(&connect_initial(0)).await;
    assert_eq!(
        c.read_to_end().await,
        [0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0x21, 0x00]
    );
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::SelectedProtocolMismatch
        }
    );
}

#[tokio::test(start_paused = true)]
async fn unknown_channel_join_uses_persona_result_and_client_can_disconnect() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona(TLS), rec.clone());
    negotiate_ssl(&mut c).await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    c.send(&erect_domain()).await;
    c.send(&attach_user()).await;
    c.read_tpkt().await;
    // Channel 1500 was never assigned: rt-no-such-channel (14), no channelId.
    c.send(&channel_join(1009, 1500)).await;
    assert_eq!(
        c.read_tpkt().await,
        [
            0x03, 0x00, 0x00, 0x0d, 0x02, 0xf0, 0x80, 0x3d, 0xc0, 0x00, 0x08, 0x05, 0xdc
        ]
    );
    // DPUm rn-user-requested from the client.
    c.send(&data(&[0x21, 0x80])).await;
    assert!(c.read_to_end().await.is_empty());
    let s = server.await.unwrap().unwrap();
    assert_eq!(
        s.disconnect,
        DisconnectReason::ClientDisconnected { reason: 3 }
    );
    assert_eq!(s.stage, Stage::McsDomain);
    // The initiator did not match the assigned user id.
    assert!(
        rec.events().iter().any(
            |e| matches!(e, RdpEvent::Anomaly { kind, .. } if kind == "channel_join_initiator")
        )
    );
}

#[tokio::test(start_paused = true)]
async fn send_data_on_a_static_channel_before_client_info() {
    let (mut c, server) = start(persona(TLS), Recorder::new());
    negotiate_ssl(&mut c).await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    c.send(&erect_domain()).await;
    c.send(&send_data_request(1007, 1004, b"rDAI")).await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::UnexpectedMcsPdu
        }
    );
}

#[tokio::test(start_paused = true)]
async fn mcs_pdu_flood_hits_the_limit() {
    let mut p = persona(TLS);
    p.limits.max_mcs_pdus = 8;
    let (mut c, server) = start(p, Recorder::new());
    negotiate_ssl(&mut c).await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    for _ in 0..9 {
        c.send(&erect_domain()).await;
    }
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::LimitExceeded
        }
    );
}

#[tokio::test(start_paused = true)]
async fn encrypted_or_standard_security_client_info_is_refused() {
    let (mut c, server) = start(persona(TLS), Recorder::new());
    negotiate_ssl(&mut c).await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    // SEC_EXCHANGE_PKT: a Security Exchange PDU, which only standard RDP security uses.
    c.send(&send_data_request(
        1007,
        1003,
        &[0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0],
    ))
    .await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::UnexpectedMcsPdu
        }
    );

    let rec = Recorder::new();
    let (mut c, server) = start(persona(TLS), rec.clone());
    negotiate_ssl(&mut c).await;
    c.send(&connect_initial(1)).await;
    c.read_tpkt().await;
    let mut info = client_info_pdu("", "bob", "x");
    info[0] |= 0x08; // SEC_ENCRYPT
    c.send(&send_data_request(1007, 1003, &info)).await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: ViolationKind::BadClientInfo
        }
    );
    // Nothing captured from an undecodable PDU beyond the cookie hint.
    assert_eq!(rec.credentials().len(), 1);
}
